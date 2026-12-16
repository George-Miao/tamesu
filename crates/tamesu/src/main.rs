mod config;
mod files;
mod login;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use compio::net::TcpStream;
use compio::time::timeout;
use compio::ws::client_async_with_config;
use compio::ws::tungstenite::client::IntoClientRequest;
use compio::ws::tungstenite::protocol::WebSocketConfig;
use compio::ws::tungstenite::{Error as SocketError, Message};
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt, select};
use http::header::AUTHORIZATION;
use http::{Request, Response, StatusCode};
use snafu::{Report, ResultExt, Snafu, ensure};
use tamesu_core::wire::{self, Answer, Call};
use tamesu_core::{TransportError, connect, send};
use url::{Position, Url};

use self::config::{Command, Source};
use self::files::Files;

enum Target {
    Http(Url),
    Files(Arc<Files>),
}

#[derive(Debug, Snafu)]
enum Error {
    #[snafu(transparent)]
    Configuration { source: config::Error },

    #[snafu(transparent)]
    Login { source: login::Error },

    #[snafu(transparent)]
    Files { source: files::Error },

    #[snafu(display("The tunnel name is already in use"))]
    NameTaken,

    #[snafu(display("The relay did not assign the requested name"))]
    NameMismatch,

    #[snafu(display("Cannot connect to the relay"))]
    Connect { source: TransportError },

    #[snafu(display("Invalid credential. Run tamesu login <URL>"))]
    Credential {
        source: http::header::InvalidHeaderValue,
    },

    #[snafu(display("Run tamesu login <URL> to get a new credential"))]
    Unauthorized,

    #[snafu(display("Relay WebSocket failed"), context(false))]
    Socket {
        #[snafu(source(from(SocketError, Box::new)))]
        source: Box<SocketError>,
    },

    #[snafu(display("The relay did not return a tunnel URL"))]
    MissingUrl,

    #[snafu(display("Invalid tunnel URL"))]
    InvalidUrl { source: url::ParseError },

    #[snafu(display("The public origin does not match the relay"))]
    OriginMismatch,

    #[snafu(display("The relay closed the tunnel"))]
    Closed,

    #[snafu(display("Invalid relay message"))]
    InvalidMessage,

    #[snafu(display("Relay {operation} timed out"))]
    Timeout {
        operation: &'static str,
        source: compio::time::Elapsed,
    },

    #[snafu(display("Cannot construct the target request"))]
    Request { source: http::Error },

    #[snafu(transparent)]
    Frame { source: wire::Error },
}

#[compio::main]
async fn main() -> Report<Error> {
    run().await.into()
}

async fn run() -> Result<(), Error> {
    match config::load()? {
        Command::Login { relay, manual } => Ok(login::run(&relay, manual).await?),
        Command::Publish {
            relay,
            source,
            name,
        } => {
            let target = match source {
                Source::Http(url) => Target::Http(url),
                Source::Files(path) => Target::Files(Arc::new(Files::open(&path)?)),
            };
            share(&relay, &target, name.as_deref()).await
        }
    }
}

async fn share(relay: &Url, target: &Target, name: Option<&str>) -> Result<(), Error> {
    let token = login::load(relay)?;
    let scheme = if relay.scheme() == "https" {
        "wss"
    } else {
        "ws"
    };
    let mut endpoint = format!("{scheme}://{}connect", &relay[Position::BeforeHost..]);
    if let Some(name) = name {
        endpoint.push_str("?name=");
        endpoint.push_str(name);
    }
    let mut request = endpoint.into_client_request()?;
    let mut auth = format!("Bearer {token}")
        .parse::<http::HeaderValue>()
        .context(CredentialSnafu)?;
    auth.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, auth);
    let mut socket = timeout(Duration::from_secs(15), async {
        let stream = connect(relay).await.context(ConnectSnafu)?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(wire::MESSAGE_LIMIT))
            .max_frame_size(Some(wire::MESSAGE_LIMIT));
        let (mut socket, _) =
            match client_async_with_config::<_, TcpStream, _>(request, stream, config).await {
                Err(SocketError::Http(response))
                    if response.status() == StatusCode::UNAUTHORIZED =>
                {
                    return UnauthorizedSnafu.fail();
                }
                Err(SocketError::Http(response)) if response.status() == StatusCode::CONFLICT => {
                    return NameTakenSnafu.fail();
                }
                result => result?,
            };
        let Some(Message::Text(url)) = socket.next().await.transpose()? else {
            return MissingUrlSnafu.fail();
        };
        let url = Url::parse(&url).context(InvalidUrlSnafu)?;
        ensure!(url.origin() == relay.origin(), OriginMismatchSnafu);
        if let Some(name) = name {
            ensure!(url.path() == format!("/{name}/"), NameMismatchSnafu);
        }
        println!("{url}");
        Ok(socket)
    })
    .await
    .context(TimeoutSnafu {
        operation: "registration",
    })??;

    let mut calls = FuturesUnordered::new();
    loop {
        let reply = select! {
            message = timeout(Duration::from_secs(75), socket.next()).fuse() => {
                let bytes = match message.context(TimeoutSnafu { operation: "read" })?.transpose()? {
                    Some(Message::Binary(bytes)) => bytes,
                    Some(Message::Ping(_) | Message::Pong(_)) => continue,
                    None | Some(Message::Close(_)) => return ClosedSnafu.fail(),
                    _ => return InvalidMessageSnafu.fail(),
                };
                let (call, body) = wire::decode(bytes)?;
                if calls.len() < wire::MAX_CALLS {
                    calls.push(forward(target, call, body));
                    continue;
                }
                // Cancellation can free a relay slot before the target finishes.
                let response = failure(StatusCode::SERVICE_UNAVAILABLE, "Too many concurrent requests");
                answer(call.id, response)
            },
            reply = calls.select_next_some() => reply,
        }?;
        timeout(Duration::from_secs(15), socket.send(reply))
            .await
            .context(TimeoutSnafu { operation: "write" })??;
    }
}

async fn forward(target: &Target, call: Call, body: Bytes) -> Result<Message, Error> {
    let id = call.id;
    let response = match target {
        Target::Http(url) => proxy(url, call, body).await?,
        Target::Files(files) => files.serve(call.method, call.path, &call.headers).await,
    };
    answer(id, response)
}

fn answer(id: u64, response: Response<Bytes>) -> Result<Message, Error> {
    let (parts, body) = response.into_parts();
    let answer = Answer {
        id,
        status: parts.status,
        headers: parts.headers,
    };
    Ok(Message::Binary(wire::encode(&answer, &body)?))
}

async fn proxy(target: &Url, mut call: Call, body: Bytes) -> Result<Response<Bytes>, Error> {
    wire::strip_routing_headers(&mut call.headers);
    let mut req = Request::builder()
        .method(call.method)
        .uri(call.path)
        .body(body)
        .context(RequestSnafu)?;
    *req.headers_mut() = call.headers;
    let result = timeout(Duration::from_secs(25), send(target, req)).await;
    let response = match result {
        Ok(Ok(response)) if !response.status().is_informational() => response,
        Ok(Ok(_)) => failure(StatusCode::BAD_GATEWAY, "Expected a final HTTP response"),
        Ok(Err(error)) => {
            eprintln!("Target request failed: {}", Report::from_error(error));
            failure(StatusCode::BAD_GATEWAY, "Target request failed")
        }
        Err(_) => failure(StatusCode::GATEWAY_TIMEOUT, "Target timed out"),
    };
    Ok(response)
}

fn failure(status: StatusCode, message: &'static str) -> Response<Bytes> {
    let mut response = Response::new(Bytes::from_static(message.as_bytes()));
    *response.status_mut() = status;
    response
}
