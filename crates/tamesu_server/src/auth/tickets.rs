use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

const CAPACITY: usize = 4096;

pub(super) type Key = [u8; 32];

pub(super) fn hash(value: &str) -> Key {
    Sha256::digest(value.as_bytes()).into()
}

pub(super) fn secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<Key>())
}

// Separate stores keep browser sessions, login codes and publisher tokens
// independent. Store only a digest of each credential.
pub(super) struct Tickets<T> {
    ttl: Duration,
    entries: RefCell<HashMap<Key, (Instant, T)>>,
}

impl<T> Tickets<T> {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: RefCell::default(),
        }
    }

    pub(super) fn insert(&self, key: &str, value: T) -> bool {
        let mut entries = self.entries.borrow_mut();
        let now = Instant::now();
        if entries.len() == CAPACITY {
            entries.retain(|_, (expiry, _)| *expiry > now);
            if entries.len() == CAPACITY {
                return false;
            }
        }
        entries.insert(hash(key), (now + self.ttl, value));
        true
    }

    pub(super) fn issue(&self, value: T) -> Option<String> {
        let key = secret();
        self.insert(&key, value).then_some(key)
    }

    pub(super) fn take(&self, key: &str) -> Option<T> {
        let (expiry, value) = self.entries.borrow_mut().remove(&hash(key))?;
        (expiry > Instant::now()).then_some(value)
    }
}

impl Tickets<Rc<str>> {
    pub(super) fn subject(&self, key: &str) -> Option<Rc<str>> {
        let entries = self.entries.borrow();
        let (expiry, subject) = entries.get(&hash(key))?;
        (*expiry > Instant::now()).then(|| Rc::clone(subject))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_replay_and_expired_credentials() {
        let grants = Tickets::new(Duration::from_secs(300));
        let code = grants.issue("alice").unwrap();
        assert_eq!(grants.take(&code), Some("alice"));
        assert_eq!(grants.take(&code), None);

        let sessions = Tickets::new(Duration::ZERO);
        let session = sessions.issue(Rc::from("alice")).unwrap();
        assert_eq!(sessions.subject(&session), None);
        assert_eq!(sessions.take(&session), None);
    }
}
