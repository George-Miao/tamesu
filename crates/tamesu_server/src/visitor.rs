use std::time::Duration;

use axum::body::HttpBody;
use axum::extract::Request;
use bytes::Bytes;
use compio::time::timeout;
use cyper_axum::ws::Message;
use http::header::{COOKIE, HeaderValue, SET_COOKIE};
use http::{HeaderMap, Method, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use tamesu_core::wire::{self, Answer, BODY_LIMIT, Call};
use tamesu_core::{Reply, text};

pub(super) fn split(uri: &Uri) -> Option<(&str, String)> {
    if uri.authority().is_some() || uri.scheme().is_some() {
        return None;
    }
    let path = uri.path().strip_prefix('/')?;
    let id = path.split('/').next()?;
    let rest = &uri.path_and_query()?.as_str()[1 + id.len()..];
    let path = if rest.starts_with('/') {
        rest.to_owned()
    } else {
        format!("/{rest}")
    };
    (!path.starts_with("//")).then_some((id, path))
}

fn reserved(cookie: &str) -> bool {
    let name = cookie.split('=').next().unwrap_or_default().trim();
    matches!(
        name,
        "__Host-tamesu" | "__Host-tamesu-state" | "tamesu" | "tamesu-state"
    )
}

fn filter_cookies(headers: &mut HeaderMap) {
    if !headers.contains_key(COOKIE) {
        return;
    }
    let cookies = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|cookie| !cookie.is_empty() && !reserved(cookie))
        .collect::<Vec<_>>()
        .join("; ");
    headers.remove(COOKIE);
    if !cookies.is_empty() {
        headers.insert(
            COOKIE,
            HeaderValue::try_from(cookies).expect("Values came from Cookie headers"),
        );
    }
}

fn payload_too_large() -> Reply {
    text(StatusCode::PAYLOAD_TOO_LARGE, "Request exceeds 8 MiB")
}

pub(super) async fn request(req: Request, path: String, id: u64) -> Result<Message, Reply> {
    let (mut parts, body) = req.into_parts();
    if parts.method == Method::CONNECT
        || parts.headers.contains_key("upgrade")
        || parts.headers.contains_key("service-worker")
    {
        return Err(text(
            StatusCode::BAD_REQUEST,
            "Only HTTP requests are supported",
        ));
    }
    if body.size_hint().lower() > BODY_LIMIT as u64 {
        return Err(payload_too_large());
    }
    wire::strip_routing_headers(&mut parts.headers);
    filter_cookies(&mut parts.headers);
    let call = Call {
        id,
        method: parts.method,
        path,
        headers: parts.headers,
    };
    let body = match timeout(
        Duration::from_secs(15),
        Limited::new(body, BODY_LIMIT).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.aggregate(),
        Ok(Err(error)) if error.is::<LengthLimitError>() => return Err(payload_too_large()),
        Ok(Err(_)) => return Err(text(StatusCode::BAD_REQUEST, "Invalid HTTP body")),
        Err(_) => return Err(text(StatusCode::REQUEST_TIMEOUT, "Upload timed out")),
    };
    match wire::encode(&call, body) {
        Ok(bytes) => Ok(Message::Binary(bytes)),
        Err(wire::Error::TooLarge) => Err(text(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "Request headers too large",
        )),
        Err(_) => Err(text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Cannot encode request",
        )),
    }
}

pub(super) fn response(answer: Answer, body: Bytes) -> Reply {
    let mut headers = answer.headers;
    wire::strip_hop_headers(&mut headers);
    for key in [
        "service-worker-allowed",
        "clear-site-data",
        "alt-svc",
        "report-to",
        "reporting-endpoints",
        "nel",
    ] {
        headers.remove(key);
    }
    if headers.contains_key(SET_COOKIE) {
        let allowed: Vec<_> = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter(|value| value.to_str().is_ok_and(|value| !reserved(value)))
            .cloned()
            .collect();
        headers.remove(SET_COOKIE);
        for value in allowed {
            headers.append(SET_COOKIE, value);
        }
    }
    // All paths share one public origin. A tunnel document must not inherit
    // the dashboard origin or read another user's statistics.
    headers.append(
        "content-security-policy",
        HeaderValue::from_static("sandbox allow-scripts allow-forms allow-popups allow-downloads"),
    );
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = answer.status;
    *response.headers_mut() = headers;
    response
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    #[compio::test]
    async fn reject_known_oversized_uploads_without_polling() {
        let body = Full::new(Bytes::from(vec![0; BODY_LIMIT + 1]))
            .inspect_frame(|_| panic!("oversized body was polled"));
        let req = Request::new(Body::new(body));
        let reply = request(req, "/".into(), 1).await.unwrap_err();
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[compio::test]
    async fn forward_fragmented_uploads_up_to_the_body_limit() {
        let blocks = [
            Bytes::from_static(&[0; 8192]),
            Bytes::from_static(&[0xff; 8192]),
        ];
        let upload = |extra: Option<Bytes>| {
            let chunks = blocks
                .clone()
                .into_iter()
                .cycle()
                .take(BODY_LIMIT / 8192)
                .chain(extra)
                .map(Ok::<_, std::io::Error>);
            Request::post("/demo/upload")
                .body(Body::from_stream(futures_util::stream::iter(chunks)))
                .unwrap()
        };
        let message = request(upload(None), "/upload".into(), 7).await.unwrap();
        let Message::Binary(bytes) = message else {
            panic!("expected a tunnel frame");
        };
        let (call, body) = wire::decode::<Call>(bytes).unwrap();
        assert_eq!(call.id, 7);
        assert_eq!(call.path, "/upload");
        assert_eq!(body.len(), BODY_LIMIT);
        assert!(
            body.chunks(8192)
                .eq(blocks.iter().cycle().take(BODY_LIMIT / 8192))
        );

        let too_large = upload(Some(Bytes::from_static(b"x")));
        let reply = request(too_large, "/upload".into(), 8).await.unwrap_err();
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn remove_only_the_first_segment() {
        for (input, expected) in [
            ("/key", "/"),
            ("/key?run=42", "/?run=42"),
            ("/key/hooks/build?run=42", "/hooks/build?run=42"),
            ("/key/key/%2F?a+b&x=%23&x=2", "/key/%2F?a+b&x=%23&x=2"),
        ] {
            let uri = input.parse().unwrap();
            let (id, path) = split(&uri).unwrap();
            assert_eq!(id, "key");
            assert_eq!(path, expected);
        }
        for input in ["/key//example.org", "http://example.org/key/test"] {
            assert!(split(&input.parse().unwrap()).is_none());
        }
    }

    #[test]
    fn keep_session_cookies_out_of_the_tunnel() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("a=1; __Host-tamesu=secret; tamesu-state=secret"),
        );
        headers.append(
            COOKIE,
            HeaderValue::from_static("tamesu=secret; b=two; __Host-tamesu-state=secret"),
        );
        filter_cookies(&mut headers);
        assert_eq!(headers[COOKIE], "a=1; b=two");
        headers.clear();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("__Host-tamesu=replace; Secure; Path=/"),
        );
        headers.append(SET_COOKIE, HeaderValue::from_static("a=1"));
        headers.append(SET_COOKIE, HeaderValue::from_static("b=two"));
        let reply = response(
            Answer {
                id: 1,
                status: StatusCode::OK,
                headers,
            },
            Bytes::new(),
        );
        let cookies = reply
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(cookies, ["a=1", "b=two"]);
    }
}
