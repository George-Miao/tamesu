use std::io;
use std::pin::pin;
use std::sync::LazyLock;
use std::time::Duration;

use bytes::Bytes;
use compio::net::TcpStream;
use compio::time::timeout;
use compio::tls::{MaybeTlsStream, TlsConnector};
use futures_util::future::{Either, select};
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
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
        // HEAD and 304 responses can advertise a Content-Length without a body.
        ensure!(
            body.size_hint().lower() <= BODY_LIMIT as u64,
            BodyTooLargeSnafu
        );
        let bytes = match Limited::new(body, BODY_LIMIT).collect().await {
            Err(error) if error.is::<LengthLimitError>() => return BodyTooLargeSnafu.fail(),
            result => result.context(ReadBodySnafu)?.to_bytes(),
        };
        Ok(Response::from_parts(parts, bytes))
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
