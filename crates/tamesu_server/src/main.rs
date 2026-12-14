mod auth;
mod config;
mod routes;
mod visitor;

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use axum::Router;
use axum::extract::{FromRequestParts, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use compio::net::TcpListener;
use compio::time::timeout;
use cyper_axum::ws::WebSocketUpgrade;
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue, LOCATION};
use send_wrapper::SendWrapper;
use snafu::{Report, ResultExt, Snafu};
use tamesu_core::{Reply, text, wire};
use url::Position;

use self::auth::Auth;
use self::routes::Routes;

#[derive(Debug, Snafu)]
enum Error {
    #[snafu(transparent)]
    Configuration { source: tamesu_core::config::Error },

    #[snafu(transparent)]
    Authentication { source: auth::Error },

    #[snafu(display("Cannot listen on {address}"))]
    Listen {
        address: SocketAddr,
        source: std::io::Error,
    },

    #[snafu(display("Cannot read the local address"))]
    Address { source: std::io::Error },

    #[snafu(display("Cannot serve the relay"))]
    Serve { source: std::io::Error },
}

struct Relay {
    auth: Auth,
    routes: Rc<Routes>,
}

// Axum requires Send handlers. Cyper polls them on the Compio thread that
// owns the route table and the OIDC sessions.
type App = SendWrapper<Rc<Relay>>;

#[compio::main]
async fn main() -> Report<Error> {
    run().await.into()
}

async fn run() -> Result<(), Error> {
    let config = config::load()?;
    let public = tamesu_core::config::relay(&config.public)?;
    let public = &public[..Position::BeforePath];
    let relay = Relay {
        auth: Auth::new(config.oidc, public).await?,
        routes: Rc::new(Routes::new(public.to_owned())),
    };
    let app = Router::new()
        .route("/connect", any(connect))
        .route("/", get(dashboard))
        .route(
            "/logo.svg",
            get(|| async { svg(include_str!("../assets/tamesu-horizontal.svg")) }),
        )
        .route(
            "/favicon.svg",
            get(|| async { svg(include_str!("../assets/tamesu-icon.svg")) }),
        )
        .route("/stats", get(stats))
        .route("/signed-out", get(signed_out))
        .route("/auth/{*path}", any(authorize))
        .fallback(visit)
        .with_state(App::new(Rc::new(relay)));
    let listener = TcpListener::bind(config.listen)
        .await
        .context(ListenSnafu {
            address: config.listen,
        })?;
    eprintln!(
        "Listening on {} for {public}",
        listener.local_addr().context(AddressSnafu)?
    );
    cyper_axum::serve(listener, app).await.context(ServeSnafu)
}

async fn connect(State(app): State<App>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &()).await;
    let Some(subject) = app.auth.authorized(&parts.headers) else {
        return text(StatusCode::UNAUTHORIZED, "Sign in with tamesu login <URL>").into_response();
    };
    let Ok(upgrade) = upgrade else {
        return text(StatusCode::BAD_REQUEST, "Expected a WebSocket upgrade").into_response();
    };
    let name = match parts.uri.query() {
        None => None,
        Some(query) => {
            let Some(name) = query
                .strip_prefix("name=")
                .filter(|name| wire::valid_name(name))
            else {
                return text(StatusCode::BAD_REQUEST, "Invalid or reserved tunnel name")
                    .into_response();
            };
            Some(name)
        }
    };
    let Some(registration) = app.routes.register(subject, name) else {
        return text(StatusCode::CONFLICT, "Tunnel name already in use").into_response();
    };
    upgrade
        .max_frame_size(wire::MESSAGE_LIMIT)
        .max_message_size(wire::MESSAGE_LIMIT)
        .on_upgrade(move |socket| async move {
            if let Err(error) = registration.publish(socket).await {
                eprintln!("Tunnel closed: {}", Report::from_error(error));
            }
        })
}

async fn visit(State(app): State<App>, req: Request) -> Reply {
    SendWrapper::new(app.routes.visit(req)).await
}

async fn authorize(State(app): State<App>, req: Request) -> Reply {
    let request = timeout(Duration::from_secs(60), app.auth.handle(req));
    let response = SendWrapper::new(request).await.unwrap_or_else(|_| {
        text(
            StatusCode::REQUEST_TIMEOUT,
            "Authentication request timed out",
        )
    });
    private(response)
}

async fn dashboard(State(app): State<App>, req: Request) -> Reply {
    if app.auth.viewer(req.headers()).is_some() {
        return html(include_str!("index.html"));
    }
    let mut response = text(StatusCode::SEE_OTHER, "");
    response
        .headers_mut()
        .insert(LOCATION, HeaderValue::from_static("/auth/dashboard"));
    private(response)
}

async fn stats(State(app): State<App>, req: Request) -> Reply {
    private(match app.auth.viewer(req.headers()) {
        Some(subject) => app.routes.stats(&subject),
        None => text(StatusCode::UNAUTHORIZED, "Sign in to see your tunnels"),
    })
}

async fn signed_out() -> Reply {
    html("<!doctype html><title>Tamesu</title><p>Signed out. <a href=\"/\">Sign in</a></p>")
}

fn private(mut response: Reply) -> Reply {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers
        .entry("content-security-policy")
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'",
        ));
    response
}

fn svg(image: &'static str) -> impl IntoResponse {
    ([(CONTENT_TYPE, "image/svg+xml")], image)
}

fn html(page: &'static str) -> Reply {
    let mut response = text(StatusCode::OK, page);
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src \
             'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    private(response)
}
