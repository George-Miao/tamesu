use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_channel::{Receiver, Sender};
use async_tungstenite::WebSocketStream;
use async_tungstenite::tokio::TokioAdapter;
use async_tungstenite::tungstenite::handshake::server::create_response_with_body;
use async_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use async_tungstenite::tungstenite::{Error as SocketError, Message};
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use compio::time::{sleep_until, timeout};
use futures_channel::oneshot;
use futures_util::{AsyncWriteExt, FutureExt, SinkExt, StreamExt, select, select_biased};
use http::StatusCode;
use http::header::{CONTENT_TYPE, HeaderValue};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use snafu::{Snafu, ensure};
use tamesu_core::wire::{self, Answer, MAX_CALLS};
use tamesu_core::{Reply, text};

use crate::visitor;

const PING: Duration = Duration::from_secs(25);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const HISTORY: usize = 50;

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(display("Publisher upgrade failed"), context(false))]
    Upgrade { source: hyper::Error },

    #[snafu(display("Publisher WebSocket failed"), context(false))]
    Socket {
        #[snafu(source(from(SocketError, Box::new)))]
        source: Box<SocketError>,
    },

    #[snafu(display("Publisher write timed out"), context(false))]
    WriteTimeout { source: compio::time::Elapsed },

    #[snafu(transparent)]
    Frame { source: wire::Error },

    #[snafu(display("Expected a final HTTP response"))]
    InvalidStatus,

    #[snafu(display("Invalid publisher message"))]
    InvalidMessage,

    #[snafu(display("Publisher did not respond to ping"))]
    PingTimeout,
}

pub(super) struct Routes {
    public: String,
    live: RefCell<HashMap<Rc<str>, Rc<Tunnel>>>,
    owners: RefCell<HashMap<Rc<str>, Rc<Account>>>,
}

#[derive(Default, Serialize)]
struct Account {
    total: Cell<u64>,
    views: Cell<u64>,
    active: RefCell<VecDeque<Rc<Record>>>,
    history: RefCell<VecDeque<Rc<Record>>>,
}

#[derive(Serialize)]
struct Record {
    label: Rc<str>,
    started: u64,
    views: Cell<u64>,
    ended: Cell<Option<u64>>,
}

struct Tunnel {
    owner: Rc<Account>,
    record: Rc<Record>,
    out: Sender<(u64, Message)>,
    pending: RefCell<HashMap<u64, oneshot::Sender<Reply>>>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Routes {
    pub(super) fn new(public: String) -> Self {
        Self {
            public,
            live: RefCell::default(),
            owners: RefCell::default(),
        }
    }

    // Claim the name before the WebSocket upgrade. The registration releases
    // it even if the upgrade fails or the publisher disconnects.
    pub(super) fn register(
        self: &Rc<Self>,
        subject: Rc<str>,
        name: Option<&str>,
    ) -> Option<Registration> {
        let mut live = self.live.borrow_mut();
        let label: Rc<str> = match name {
            Some(name) if live.contains_key(name) => return None,
            Some(name) => name.into(),
            None => loop {
                let id = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 9]>());
                if !live.contains_key(id.as_str()) {
                    break id.into();
                }
            },
        };
        let owner = self.owners.borrow_mut().entry(subject).or_default().clone();
        owner.total.set(owner.total.get() + 1);
        let (out, queue) = async_channel::bounded(MAX_CALLS);
        let record = Rc::new(Record {
            label: label.clone(),
            started: now(),
            views: Cell::default(),
            ended: Cell::default(),
        });
        owner.active.borrow_mut().push_front(record.clone());
        let tunnel = Rc::new(Tunnel {
            owner,
            record,
            out,
            pending: RefCell::default(),
        });
        live.insert(label, tunnel.clone());
        Some(Registration {
            routes: self.clone(),
            tunnel,
            queue,
        })
    }

    pub(super) async fn visit(&self, req: Request) -> Reply {
        let Some((id, path)) = visitor::split(req.uri()) else {
            return text(StatusCode::BAD_REQUEST, "Invalid request path");
        };
        let Some(tunnel) = self.live.borrow().get(id).cloned() else {
            return text(StatusCode::NOT_FOUND, "No active tunnel");
        };
        tunnel.visit(req, path).await
    }

    pub(super) fn stats(&self, subject: &str) -> Reply {
        let owners = self.owners.borrow();
        let empty = Account::default();
        let account = owners.get(subject).map(Rc::as_ref).unwrap_or(&empty);
        let bytes = serde_json::to_vec(account).expect("Stats contain only JSON values");
        let mut response = text(StatusCode::OK, bytes);
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response
    }
}

pub(super) struct Registration {
    routes: Rc<Routes>,
    tunnel: Rc<Tunnel>,
    queue: Receiver<(u64, Message)>,
}

type WebSocket = WebSocketStream<TokioAdapter<TokioIo<Upgraded>>>;

// Keep access to the upgraded transport so we can flush the close reply.
pub(super) fn upgrade(req: &mut Request) -> Option<(Response, OnUpgrade)> {
    let response = create_response_with_body(req, Body::empty).ok()?;
    Some((response, req.extensions_mut().remove::<OnUpgrade>()?))
}

impl Registration {
    pub(super) async fn publish(self, upgrade: OnUpgrade) -> Result<(), Error> {
        let io = TokioAdapter::new(TokioIo::new(upgrade.await?));
        let config = WebSocketConfig::default()
            .max_frame_size(Some(wire::MESSAGE_LIMIT))
            .max_message_size(Some(wire::MESSAGE_LIMIT));
        let mut socket = WebSocket::from_raw_socket(io, Role::Server, Some(config)).await;
        let url = format!("{}/{}/", self.routes.public, self.tunnel.record.label);
        timeout(WRITE_TIMEOUT, socket.send(Message::Text(url.into()))).await??;
        if let Some(mut closing) = self.tunnel.run(socket, &self.queue).await? {
            // Release the route and pending visits before waiting on the peer.
            drop(self);
            timeout(WRITE_TIMEOUT, async {
                // Tungstenite finishes closing once it has written the frame.
                // Cyper may still hold those bytes in its transport buffer.
                closing.flush().await?;
                closing.get_mut().flush().await.map_err(SocketError::Io)
            })
            .await??;
        }
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let tunnel = &self.tunnel;
        let record = &tunnel.record;
        self.routes.live.borrow_mut().remove(&record.label);
        tunnel.pending.borrow_mut().clear();
        record.ended.set(Some(now()));
        tunnel
            .owner
            .active
            .borrow_mut()
            .retain(|item| !Rc::ptr_eq(item, record));
        let mut history = tunnel.owner.history.borrow_mut();
        history.push_front(record.clone());
        history.truncate(HISTORY);
    }
}

struct Pending<'a> {
    tunnel: &'a Tunnel,
    id: u64,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.tunnel.pending.borrow_mut().remove(&self.id);
    }
}

impl Tunnel {
    fn reserve(&self) -> Option<(Pending<'_>, oneshot::Receiver<Reply>)> {
        let mut pending = self.pending.borrow_mut();
        if pending.len() >= MAX_CALLS {
            return None;
        }
        let id = self.record.views.get() + 1;
        self.record.views.set(id);
        self.owner.views.set(self.owner.views.get() + 1);
        let (tx, rx) = oneshot::channel();
        pending.insert(id, tx);
        Some((Pending { tunnel: self, id }, rx))
    }

    async fn visit(&self, req: Request, path: String) -> Reply {
        let Some((pending, mut rx)) = self.reserve() else {
            return text(StatusCode::SERVICE_UNAVAILABLE, "Tunnel busy");
        };
        let id = pending.id;
        let closed = || text(StatusCode::BAD_GATEWAY, "Tunnel closed");
        let message = select_biased! {
            result = visitor::request(req, path, id).fuse() => match result {
                Ok(message) => message,
                Err(response) => return response,
            },
            // A canceled oneshot reports itself terminated before yielding its
            // error. Fuse the borrow so select still observes the disconnect.
            _ = (&mut rx).fuse() => return closed(),
        };
        if self.out.try_send((id, message)).is_err() {
            return text(StatusCode::BAD_GATEWAY, "Tunnel unavailable");
        }
        match timeout(Duration::from_secs(35), rx).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => closed(),
            Err(_) => text(StatusCode::GATEWAY_TIMEOUT, "Tunnel timed out"),
        }
    }

    async fn run(
        &self,
        mut socket: WebSocket,
        queue: &Receiver<(u64, Message)>,
    ) -> Result<Option<WebSocket>, Error> {
        let mut next_ping = Instant::now() + PING;
        let mut waiting = false;
        loop {
            let message = select! {
                result = socket.next().fuse() => {
                    match result.transpose()? {
                        None => return Ok(None),
                        Some(Message::Close(_)) => return Ok(Some(socket)),
                        Some(Message::Binary(bytes)) => {
                            let (answer, body) = wire::decode::<Answer>(bytes)?;
                            ensure!(!answer.status.is_informational(), InvalidStatusSnafu);
                            if let Some(tx) = self.pending.borrow_mut().remove(&answer.id) {
                                let _ = tx.send(visitor::response(answer, body));
                            }
                        }
                        Some(Message::Pong(_)) => waiting = false,
                        Some(Message::Ping(_)) => (),
                        _ => return InvalidMessageSnafu.fail(),
                    }
                    continue;
                },
                item = queue.recv().fuse() => {
                    let Ok((id, message)) = item else { return Ok(None) };
                    if !self.pending.borrow().contains_key(&id) {
                        continue;
                    }
                    message
                },
                () = sleep_until(next_ping).fuse() => {
                    ensure!(!waiting, PingTimeoutSnafu);
                    next_ping = Instant::now() + PING;
                    waiting = true;
                    Message::Ping(Bytes::new())
                },
            };
            timeout(WRITE_TIMEOUT, socket.send(message)).await??;
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use serde_json::{Value, json};

    use super::*;

    async fn stats(routes: &Routes, subject: &str) -> Value {
        let body = routes
            .stats(subject)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[compio::test]
    async fn disconnect_cancels_calls_and_only_updates_the_owner() {
        let routes = Rc::new(Routes::new("https://relay.test".to_owned()));
        let alice = routes.register("alice".into(), None).unwrap();
        let bob = routes.register("bob".into(), None).unwrap();
        let tunnel = alice.tunnel.clone();
        let (_pending, reply) = tunnel.reserve().unwrap();
        let before = stats(&routes, "bob").await;
        assert_eq!(before["total"], 1);
        assert_eq!(before["views"], 0);
        assert_eq!(before["active"].as_array().unwrap().len(), 1);
        assert_eq!(
            before["active"][0]["label"],
            bob.tunnel.record.label.as_ref()
        );

        drop(alice);
        assert!(reply.await.is_err());
        assert!(!routes.live.borrow().contains_key(&tunnel.record.label));
        assert_eq!(stats(&routes, "bob").await, before);
        let after = stats(&routes, "alice").await;
        assert_eq!(after["active"], json!([]));
        assert_eq!(after["views"], 1);
        assert_eq!(after["history"][0]["label"], tunnel.record.label.as_ref());
        assert_eq!(after["history"][0]["views"], 1);
        assert!(after["history"][0]["ended"].is_number());
    }

    #[compio::test]
    async fn publisher_receives_close_reply_after_name_is_released() {
        use axum::Router;
        use axum::routing::get;
        use compio::net::{TcpListener, TcpStream};
        use compio::ws::tungstenite::protocol::CloseFrame;
        use compio::ws::tungstenite::protocol::frame::coding::CloseCode;
        use send_wrapper::SendWrapper;

        let routes = Rc::new(Routes::new("https://relay.test".into()));
        let state = SendWrapper::new(routes.clone());
        let app = Router::new().route(
            "/",
            get(move |mut req: Request| async move {
                let (response, upgrade) = upgrade(&mut req).unwrap();
                let registration = state.register("alice".into(), Some("preview")).unwrap();
                compio::runtime::spawn(async move {
                    registration.publish(upgrade).await.unwrap();
                })
                .detach();
                response
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = compio::runtime::spawn(async move {
            cyper_axum::serve(listener, app).await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut client, _) =
            compio::ws::client_async::<_, TcpStream, _>(format!("ws://{addr}/"), stream)
                .await
                .unwrap();
        assert!(matches!(client.next().await, Some(Ok(Message::Text(_)))));
        let body = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let request = Request::post("/preview/upload")
            .body(Body::from_stream(body))
            .unwrap();
        let mut visit = std::pin::pin!(routes.visit(request));
        assert!(futures_util::poll!(&mut visit).is_pending());
        let close = Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "done".into(),
        }));
        client.send(close.clone()).await.unwrap();
        let reply = timeout(Duration::from_secs(5), client.next())
            .await
            .unwrap();
        assert_eq!(reply.unwrap().unwrap(), close);
        assert_eq!(
            visit.now_or_never().unwrap().status(),
            StatusCode::BAD_GATEWAY
        );
        assert!(routes.register("bob".into(), Some("preview")).is_some());
    }

    #[compio::test]
    async fn disconnect_interrupts_an_unfinished_upload() {
        let routes = Rc::new(Routes::new("https://relay.test".to_owned()));
        let registration = routes.register("alice".into(), Some("preview")).unwrap();
        let body = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let request = Request::post("/preview/upload")
            .body(axum::body::Body::from_stream(body))
            .unwrap();
        let mut visit = std::pin::pin!(routes.visit(request));
        assert!(futures_util::poll!(&mut visit).is_pending());

        drop(registration);
        let response = visit.now_or_never().expect("still waiting for body");
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    }

    #[compio::test]
    async fn a_name_is_exclusive_until_disconnect() {
        let routes = Rc::new(Routes::new("https://relay.test".to_owned()));
        let alice = routes.register("alice".into(), Some("preview")).unwrap();
        assert!(routes.register("bob".into(), Some("preview")).is_none());
        assert_eq!(stats(&routes, "bob").await["total"], 0);
        assert_eq!(
            stats(&routes, "alice").await["active"][0]["label"],
            "preview"
        );
        drop(alice);
        let _bob = routes.register("bob".into(), Some("preview")).unwrap();
        assert_eq!(stats(&routes, "bob").await["active"][0]["label"], "preview");
        assert_eq!(
            stats(&routes, "alice").await["history"][0]["label"],
            "preview"
        );
    }

    #[test]
    fn cancellation_releases_capacity_without_reusing_request_ids() {
        let routes = Rc::new(Routes::new("https://relay.test".to_owned()));
        let registration = routes.register("alice".into(), None).unwrap();
        let tunnel = &registration.tunnel;
        let mut calls: Vec<_> = (0..MAX_CALLS).map(|_| tunnel.reserve().unwrap()).collect();
        assert!(tunnel.reserve().is_none());
        let (cancelled, mut reply) = calls.pop().unwrap();
        let id = cancelled.id;
        drop(cancelled);
        assert!(reply.try_recv().is_err());
        let (next, _) = tunnel.reserve().unwrap();
        assert_ne!(next.id, id);
    }
}
