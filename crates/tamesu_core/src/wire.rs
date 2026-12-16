use bytes::{Buf, BufMut, Bytes};
use http::header::{CONNECTION, HeaderName};
use http::{HeaderMap, Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use snafu::{ResultExt, Snafu, ensure};

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Cannot encode the HTTP message"))]
    Encode { source: postcard::Error },

    #[snafu(display("Invalid tunnel message"))]
    Decode { source: postcard::Error },

    #[snafu(display("HTTP message exceeds the tunnel limit"))]
    TooLarge,
}

pub const BODY_LIMIT: usize = 8 * 1024 * 1024;
pub const MAX_CALLS: usize = 32;
const HEAD_LIMIT: usize = 512 * 1024;

pub const MESSAGE_LIMIT: usize = BODY_LIMIT + HEAD_LIMIT;

/// A tunnel name must fit in one path segment and leave relay routes available.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && !matches!(name, "auth" | "connect" | "stats" | "signed-out")
}

#[derive(Deserialize, Serialize)]
pub struct Call {
    pub id: u64,

    #[serde(with = "http_serde::method")]
    pub method: Method,

    pub path: String,

    #[serde(with = "http_serde::header_map")]
    pub headers: HeaderMap,
}

#[derive(Deserialize, Serialize)]
pub struct Answer {
    pub id: u64,

    #[serde(with = "http_serde::status_code")]
    pub status: StatusCode,

    #[serde(with = "http_serde::header_map")]
    pub headers: HeaderMap,
}

/// Encode the head and body. Reject messages that exceed either size limit.
pub fn encode(head: &impl Serialize, body: impl Buf) -> Result<Bytes, Error> {
    let mut bytes = postcard::to_stdvec(head).context(EncodeSnafu)?;
    ensure!(
        bytes.len() <= HEAD_LIMIT && body.remaining() <= BODY_LIMIT,
        TooLargeSnafu
    );
    bytes.put(body);
    Ok(bytes.into())
}

/// Read a self-delimiting head and the raw body. Reject malformed or oversized
/// messages.
pub fn decode<T: DeserializeOwned>(bytes: Bytes) -> Result<(T, Bytes), Error> {
    let (head, body) = postcard::take_from_bytes(&bytes).context(DecodeSnafu)?;
    ensure!(
        bytes.len() - body.len() <= HEAD_LIMIT && body.len() <= BODY_LIMIT,
        TooLargeSnafu
    );
    Ok((head, bytes.slice(bytes.len() - body.len()..)))
}

// Hyper sets the framing for each new HTTP connection.
pub fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for key in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
    ] {
        headers.remove(key);
    }
}

pub fn strip_routing_headers(headers: &mut HeaderMap) {
    strip_hop_headers(headers);
    for key in [
        "host",
        "forwarded",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-forwarded-for",
        "x-original-url",
        "x-rewrite-url",
    ] {
        headers.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_names_cannot_claim_relay_routes_or_change_the_path() {
        assert!(valid_name("demo-1_ABC"));
        assert!(valid_name(&"x".repeat(64)));
        assert!(!valid_name(&"x".repeat(65)));
        for name in [
            "",
            "auth",
            "stats",
            "connect",
            "signed-out",
            "logo.svg",
            "favicon.svg",
            "..",
            "a/b",
            "a?b",
            "a%2fb",
        ] {
            assert!(!valid_name(name), "{name}");
        }
    }

    #[test]
    fn preserve_binary_body_and_repeated_headers() {
        let mut headers = HeaderMap::new();
        headers.append("x-test", "first".parse().unwrap());
        headers.append("x-test", http::HeaderValue::from_bytes(b"\xff").unwrap());
        let answer = Answer {
            id: 78,
            status: StatusCode::CREATED,
            headers,
        };
        let payload = b"\0\xff\r\n";
        let bytes = encode(&answer, &payload[..]).unwrap();
        let (received, body) = decode::<Answer>(bytes).unwrap();
        assert_eq!(received.id, 78);
        assert_eq!(received.status, StatusCode::CREATED);
        assert_eq!(received.headers, answer.headers);
        assert_eq!(body, &payload[..]);
    }
}
