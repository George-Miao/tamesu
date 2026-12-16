use std::io;
use std::pin::pin;
use std::sync::LazyLock;
use std::time::Duration;

use bytes::Bytes;
use compio::net::TcpStream;
use compio::time::timeout;
use compio::tls::{MaybeTlsStream, TlsConnector};
use futures_util::StreamExt;
use futures_util::future::{Either, select};
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Body;
use hyper::client::conn::http1;
use rustls::{ClientConfig, RootCertStore};
use smol_hyper::rt::FuturesIo;
use snafu::{OptionExt, ResultExt, Snafu, ensure};
use url::{Host, Position, Url};

use crate::wire::BODY_LIMIT;

pub type Reply = Response<Full<Bytes>>;

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Invalid URL"))]
    ParseUrl { source: url::ParseError },

    #[snafu(display("Use an HTTP or HTTPS origin without credentials, a path, or a query"))]
    InvalidOrigin,

    #[snafu(display("Use HTTPS outside loopback"))]
    Insecure,

    #[snafu(display("Expected an origin-form request"))]
    InvalidPath,

    #[snafu(display("Invalid HTTP host"))]
    Host {
        source: http::header::InvalidHeaderValue,
    },

    #[snafu(display("Cannot connect to {host}:{port}"))]
    Connect {
        host: String,
        port: u16,
        source: io::Error,
    },

    #[snafu(display("Cannot set TCP_NODELAY"))]
    ConfigureSocket { source: io::Error },

    #[snafu(display("TLS handshake failed for {host}"))]
    Handshake { host: String, source: io::Error },

    #[snafu(display("HTTP exchange failed"), context(false))]
    Exchange { source: hyper::Error },

    #[snafu(display("HTTP response body exceeds {BODY_LIMIT} bytes"))]
    BodyTooLarge,

    #[snafu(display("Cannot read the HTTP response body"))]
    ReadBody {
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[snafu(display("Cannot construct the HTTP request URI"))]
    RequestUri { source: http::Error },

    #[snafu(display("Authentication request timed out"))]
    Timeout { source: compio::time::Elapsed },
}

type Result<T, E = Error> = std::result::Result<T, E>;

pub fn text(status: StatusCode, body: impl Into<Bytes>) -> Reply {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

pub fn secure(url: &Url) -> bool {
    url.scheme() == "https"
        || (url.scheme() == "http"
            && match url.host() {
                Some(Host::Domain("localhost")) => true,
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            })
}

/// Parse a service origin. Reject credentials, non-HTTP schemes and paths.
pub fn origin(value: &str) -> Result<Url> {
    let url = Url::parse(value).context(ParseUrlSnafu)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && &url[Position::BeforePath..] == "/",
        InvalidOriginSnafu
    );
    Ok(url)
}

static TLS: LazyLock<TlsConnector> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(std::sync::Arc::new(config))
});

/// Open an HTTP or HTTPS connection. Return TCP and TLS errors with the host.
pub async fn connect(url: &Url) -> Result<MaybeTlsStream<TcpStream>> {
    ensure!(matches!(url.scheme(), "http" | "https"), InvalidOriginSnafu);
    let host = url
        .host_str()
        .context(InvalidOriginSnafu)?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().context(InvalidOriginSnafu)?;
    let socket = TcpStream::connect((host, port))
        .await
        .context(ConnectSnafu { host, port })?;
    socket.set_nodelay(true).context(ConfigureSocketSnafu)?;
    if url.scheme() == "http" {
        return Ok(MaybeTlsStream::new_plain(socket));
    }
    let stream = TLS
        .connect(host, socket)
        .await
        .context(HandshakeSnafu { host })?;
    Ok(MaybeTlsStream::new_tls(stream))
}

// The socket and Host always come from the configured origin. Never resolve the
// request path as a URL or follow a redirect from the target.
pub async fn send(target: &Url, mut request: Request<Bytes>) -> Result<Response<Bytes>> {
    let uri = request.uri();
    ensure!(
        uri.scheme().is_none()
            && uri.authority().is_none()
            && uri.path().starts_with('/')
            && !uri.path().starts_with("//")
            && request.method() != http::Method::CONNECT,
        InvalidPathSnafu
    );
    let host = &target[Position::BeforeHost..Position::AfterPort];
    request
        .headers_mut()
        .insert(HOST, host.parse().context(HostSnafu)?);
    let socket = connect(target).await?;
    let (mut sender, connection) = http1::handshake(FuturesIo::new(socket)).await?;
    let exchange = async {
        let response = sender.send_request(request.map(Full::new)).await?;
        let (parts, body) = response.into_parts();
        Ok(Response::from_parts(parts, read_body(body).await?))
    };
    // Drop both futures on timeout. A peer can close after sending the last
    // byte, before the response future reads it from Hyper's buffer.
    match select(pin!(exchange), pin!(connection)).await {
        Either::Left((result, _)) => result,
        Either::Right((result, exchange)) => {
            result?;
            exchange.await
        }
    }
}

async fn read_body<B>(body: B) -> Result<Bytes>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // HEAD and 304 responses can advertise a Content-Length without a body.
    let lower = body.size_hint().lower();
    ensure!(lower <= BODY_LIMIT as u64, BodyTooLargeSnafu);

    let mut chunks = body.into_data_stream();
    let mut first = None;
    let mut buf = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(Into::into).context(ReadBodySnafu)?;
        if chunk.is_empty() {
            continue;
        }

        // Keep one chunk zero-copy without pinning a list of buffers.
        let len = first.as_ref().map_or(buf.len(), Bytes::len);
        ensure!(chunk.len() <= BODY_LIMIT - len, BodyTooLargeSnafu);
        if len == 0 {
            first = Some(chunk);
            continue;
        }

        let needed = len + chunk.len();
        if needed > buf.capacity() {
            // Use the hint to cap growth, not to allocate a large advertised
            // body before it arrives.
            let ceiling = if needed <= lower as usize {
                lower as usize
            } else {
                BODY_LIMIT
            };
            buf.reserve_exact(needed.next_power_of_two().min(ceiling) - buf.len());
        }
        if let Some(head) = first.take() {
            buf.extend_from_slice(&head);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(first.unwrap_or_else(|| buf.into()))
}

/// Send an authentication request. Reject remote HTTP and do not follow
/// redirects.
pub async fn fetch(req: Request<Vec<u8>>) -> Result<Response<Vec<u8>>> {
    let target = Url::parse(&req.uri().to_string()).context(ParseUrlSnafu)?;
    ensure!(secure(&target), InsecureSnafu);
    let mut req = req.map(Bytes::from);
    *req.uri_mut() = Uri::builder()
        .path_and_query(
            req.uri()
                .path_and_query()
                .context(InvalidPathSnafu)?
                .clone(),
        )
        .build()
        .context(RequestUriSnafu)?;
    let response = timeout(Duration::from_secs(15), send(&target, req))
        .await
        .context(TimeoutSnafu)??;
    Ok(response.map(|bytes| bytes.to_vec()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures_util::stream;
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    use super::*;

    async fn fragments(
        frames: impl IntoIterator<Item = io::Result<Frame<Bytes>>>,
    ) -> Result<Bytes> {
        read_body(StreamBody::new(stream::iter(frames))).await
    }

    #[compio::test]
    async fn releases_fragments_while_reading() {
        let owner: Arc<[u8]> = Arc::from(*b"x");
        let frames = (0..4096).map(|_| {
            // Only the first chunk may still own a reference between polls.
            assert!(Arc::strong_count(&owner) <= 2);
            Ok(Frame::data(Bytes::from_owner(owner.clone())))
        });
        let bytes = fragments(frames).await.unwrap();
        assert_eq!(bytes.as_ref(), &[b'x'; 4096]);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[compio::test]
    async fn preserves_a_single_nonempty_chunk() {
        let data = Bytes::from_static(b"reply");
        let bytes = fragments([
            Ok(Frame::data(Bytes::new())),
            Ok(Frame::data(data.clone())),
            Ok(Frame::data(Bytes::new())),
            Ok(Frame::trailers(http::HeaderMap::new())),
        ])
        .await
        .unwrap();
        assert_eq!(bytes, data);
        assert_eq!(bytes.as_ptr(), data.as_ptr());
    }

    #[compio::test]
    async fn limits_the_sum_of_unknown_length_chunks() {
        let prefix = Bytes::from(vec![0; BODY_LIMIT - 1]);
        let read = |tail| {
            fragments([
                Ok(Frame::data(prefix.clone())),
                Ok(Frame::data(Bytes::from_static(tail))),
            ])
        };
        let bytes = read(b"x").await.unwrap();
        assert_eq!(bytes.len(), BODY_LIMIT);
        assert_eq!(bytes[BODY_LIMIT - 1], b'x');
        assert!(matches!(read(b"xy").await, Err(Error::BodyTooLarge)));
    }

    #[compio::test]
    async fn propagates_read_errors_after_trailers() {
        let error = fragments([
            Ok(Frame::data(Bytes::from_static(b"reply"))),
            Ok(Frame::trailers(http::HeaderMap::new())),
            Err(io::ErrorKind::UnexpectedEof.into()),
        ])
        .await
        .unwrap_err();
        let Error::ReadBody { source } = error else {
            panic!("unexpected error: {error}");
        };
        let source = source.downcast::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
    }
}
