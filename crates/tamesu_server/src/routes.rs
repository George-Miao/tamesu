use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_channel::{Receiver, Sender};
use axum::extract::Request;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use compio::time::{sleep_until, timeout};
use cyper_axum::ws::{Message, WebSocket};
use futures_channel::oneshot;
use futures_util::{FutureExt, select, select_biased};
use http::StatusCode;
use http::header::{CONTENT_TYPE, HeaderValue};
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
    #[snafu(display("Publisher WebSocket failed"), context(false))]
    Socket { source: axum::Error },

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

impl Registration {
    pub(super) async fn publish(self, mut socket: WebSocket) -> Result<(), Error> {
        let url = format!("{}/{}/", self.routes.public, self.tunnel.record.label);
        timeout(WRITE_TIMEOUT, socket.send(Message::Text(url.into()))).await??;
        self.tunnel.run(socket, &self.queue).await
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
    ) -> Result<(), Error> {
        let mut next_ping = Instant::now() + PING;
        let mut waiting = false;
        loop {
            let message = select! {
                result = socket.recv().fuse() => {
                    match result.transpose()? {
                        None | Some(Message::Close(_)) => return Ok(()),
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
                    let Ok((id, message)) = item else { return Ok(()) };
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
