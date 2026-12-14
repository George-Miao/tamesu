mod tickets;

use std::collections::HashSet;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use axum::extract::Request;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::{ALLOW, AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreClientAuthMethod, CoreProviderMetadata,
    CoreTokenResponse,
};
use openidconnect::{
    AccessTokenHash, AuthType, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, TokenResponse,
};
use serde::Deserialize;
use snafu::{OptionExt, ResultExt, Snafu, ensure};
use tamesu_core::{Reply, TransportError, fetch, secure, text};
use url::{Url, form_urlencoded};

use self::tickets::{Key, Tickets, hash, secret};
use crate::config::Oidc;

const LOGIN_TTL: Duration = Duration::from_secs(10 * 60);
const GRANT_TTL: Duration = Duration::from_secs(5 * 60);
const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointMaybeSet,
>;

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(display("Empty OIDC setting: {field}"))]
    Empty { field: &'static str },

    #[snafu(display("Invalid subject in oidc.subjects"))]
    InvalidSubject,

    #[snafu(display("Invalid OIDC callback URL"))]
    Callback { source: url::ParseError },

    #[snafu(display("Invalid oidc.issuer URL"))]
    Issuer { source: url::ParseError },

    #[snafu(display("Invalid OIDC issuer. Use HTTPS outside loopback and omit the query"))]
    InvalidIssuer,

    #[snafu(display("OIDC discovery failed"))]
    Discovery {
        #[snafu(source(from(openidconnect::DiscoveryError<TransportError>, Box::new)))]
        source: Box<openidconnect::DiscoveryError<TransportError>>,
    },

    #[snafu(display("Missing OIDC token endpoint"))]
    MissingEndpoint,

    #[snafu(display(
        "OIDC endpoints must use HTTPS outside loopback and omit credentials and fragments"
    ))]
    InvalidEndpoint,

    #[snafu(display("The OIDC provider does not support client secret authentication"))]
    UnsupportedAuth,
}

pub(super) struct Auth {
    issuer: String,
    client: Client,
    subjects: HashSet<String>,
    session_cookie: Cookie,
    state_cookie: Cookie,
    logins: Tickets<Login>,
    grants: Tickets<Grant>,
    sessions: Tickets<Rc<str>>,
    bearers: Tickets<Rc<str>>,
}

struct Login {
    nonce: Nonce,
    verifier: PkceCodeVerifier,
    flow: Flow,
}

enum Flow {
    Cli(Publisher),
    Dashboard(Key),
}

struct Publisher {
    challenge: Key,
    port: Option<u16>,
}

struct Grant {
    challenge: Key,
    subject: Rc<str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    code: String,
    verifier: String,
}

impl Auth {
    pub(super) async fn new(config: Oidc, public: &str) -> Result<Self, Error> {
        ensure!(
            !config.client_id.trim().is_empty(),
            EmptySnafu {
                field: "oidc.client_id"
            }
        );
        ensure!(
            !config.client_secret.trim().is_empty(),
            EmptySnafu {
                field: "oidc.client_secret"
            }
        );
        ensure!(
            config.subjects.iter().all(|id| valid_subject(id)),
            InvalidSubjectSnafu
        );
        let subjects = config.subjects.into_iter().collect();
        let redirect =
            RedirectUrl::new(format!("{public}/auth/callback")).context(CallbackSnafu)?;
        let (session_cookie, state_cookie) = if redirect.url().scheme() == "https" {
            (Cookie("__Host-tamesu"), Cookie("__Host-tamesu-state"))
        } else {
            (Cookie("tamesu"), Cookie("tamesu-state"))
        };
        let issuer = IssuerUrl::new(config.issuer.clone()).context(IssuerSnafu)?;
        ensure!(
            endpoint(issuer.url()) && issuer.url().query().is_none(),
            InvalidIssuerSnafu
        );
        let metadata = CoreProviderMetadata::discover_async(issuer, &fetch)
            .await
            .context(DiscoverySnafu)?;
        let token = metadata.token_endpoint().context(MissingEndpointSnafu)?;
        ensure!(
            endpoint(metadata.authorization_endpoint().url()) && endpoint(token.url()),
            InvalidEndpointSnafu
        );
        let auth = match metadata.token_endpoint_auth_methods_supported() {
            Some(methods) if !methods.contains(&CoreClientAuthMethod::ClientSecretBasic) => {
                ensure!(
                    methods.contains(&CoreClientAuthMethod::ClientSecretPost),
                    UnsupportedAuthSnafu
                );
                AuthType::RequestBody
            }
            _ => AuthType::BasicAuth,
        };
        let token = token.clone();
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id),
            Some(ClientSecret::new(config.client_secret)),
        )
        .set_token_uri(token)
        .set_auth_type(auth)
        .set_redirect_uri(redirect);

        Ok(Self {
            issuer: config.issuer,
            client,
            subjects,
            session_cookie,
            state_cookie,
            logins: Tickets::new(LOGIN_TTL),
            grants: Tickets::new(GRANT_TTL),
            sessions: Tickets::new(SESSION_TTL),
            bearers: Tickets::new(SESSION_TTL),
        })
    }

    pub(super) fn authorized(&self, headers: &HeaderMap) -> Option<Rc<str>> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        self.bearers.subject(token.trim_start_matches(' '))
    }

    pub(super) fn viewer(&self, headers: &HeaderMap) -> Option<Rc<str>> {
        self.sessions.subject(self.session_cookie.get(headers)?)
    }

    pub(super) async fn handle(&self, req: Request) -> Reply {
        let query = req.uri().query().unwrap_or_default();
        match (req.method(), req.uri().path()) {
            (&Method::GET, "/auth/login") => match Publisher::parse(query) {
                Some(publisher) => self.start(Flow::Cli(publisher)),
                None => text(
                    StatusCode::BAD_REQUEST,
                    "Invalid login challenge or callback port",
                ),
            },
            (&Method::GET, "/auth/dashboard") => {
                let binding = secret();
                let mut reply = self.start(Flow::Dashboard(hash(&binding)));
                if reply.status().is_redirection() {
                    self.state_cookie.set(&mut reply, &binding, LOGIN_TTL);
                }
                reply
            }
            (&Method::GET, "/auth/callback") => self.callback(query, req.headers()).await,
            (&Method::POST, "/auth/token") => self.token(req).await,
            (&Method::POST, "/auth/logout") => self.logout(req.headers()),
            (_, "/auth/login" | "/auth/dashboard" | "/auth/callback") => method_not_allowed("GET"),
            (_, "/auth/token" | "/auth/logout") => method_not_allowed("POST"),
            _ => text(StatusCode::NOT_FOUND, "Not found"),
        }
    }

    fn start(&self, flow: Flow) -> Reply {
        // This PKCE verifier belongs to the relay, not the CLI.
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge)
            .url();
        if !self.logins.insert(
            state.secret(),
            Login {
                nonce,
                verifier,
                flow,
            },
        ) {
            return busy();
        }
        let mut location = HeaderValue::from_maybe_shared(Bytes::from(String::from(url)))
            .expect("The authorization URL is percent encoded");
        location.set_sensitive(true);
        let mut reply = text(StatusCode::FOUND, "");
        reply.headers_mut().insert(LOCATION, location);
        reply
    }

    async fn callback(&self, query: &str, headers: &HeaderMap) -> Reply {
        let mut state = None;
        let mut code = None;
        let mut denied = false;
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            match name.as_ref() {
                "state" if state.is_none() => state = Some(value),
                "code" if code.is_none() => code = Some(value),
                "state" | "code" => {
                    return text(StatusCode::BAD_REQUEST, "Duplicate OIDC parameter");
                }
                "iss" if value != self.issuer => {
                    return text(StatusCode::BAD_REQUEST, "Wrong issuer");
                }
                "error" => denied = true,
                _ => {}
            }
        }
        // Consume before any network I/O so concurrent callbacks cannot both
        // succeed.
        let Some(login) = state.and_then(|key| self.logins.take(&key)) else {
            return text(StatusCode::BAD_REQUEST, "Invalid or expired login state");
        };
        let browser = matches!(login.flow, Flow::Dashboard(_));
        if let Flow::Dashboard(expected) = login.flow
            && self.state_cookie.get(headers).map(hash) != Some(expected)
        {
            return text(StatusCode::BAD_REQUEST, "Restart login in the same browser");
        }
        let mut reply = if denied {
            text(StatusCode::FORBIDDEN, "OIDC login denied")
        } else if let Some(code) = code.filter(|code| !code.is_empty()) {
            self.exchange(login, AuthorizationCode::new(code.into_owned()), headers)
                .await
        } else {
            text(StatusCode::BAD_REQUEST, "Missing OIDC authorization code")
        };
        if browser {
            self.state_cookie.set(&mut reply, "", Duration::ZERO);
        }
        reply
    }

    async fn exchange(&self, login: Login, code: AuthorizationCode, headers: &HeaderMap) -> Reply {
        let Ok(tokens) = self
            .client
            .exchange_code(code)
            .set_pkce_verifier(login.verifier)
            .request_async(&fetch)
            .await
        else {
            return text(StatusCode::BAD_GATEWAY, "OIDC code exchange failed");
        };
        let Some(subject) = self.verify(&tokens, &login.nonce) else {
            return text(StatusCode::FORBIDDEN, "Invalid OIDC ID token");
        };
        if !self.subjects.is_empty() && !self.subjects.contains(subject) {
            return text(StatusCode::FORBIDDEN, "This account is not allowed");
        }
        let subject = Rc::from(subject);
        match login.flow {
            Flow::Cli(publisher) => {
                let Some(code) = self.grants.issue(Grant {
                    challenge: publisher.challenge,
                    subject,
                }) else {
                    return busy();
                };
                publisher.complete(code)
            }
            Flow::Dashboard(_) => {
                let Some(id) = self.sessions.issue(subject) else {
                    return busy();
                };
                if let Some(old) = self.session_cookie.get(headers) {
                    self.sessions.take(old);
                }
                let mut reply = redirect("/");
                self.session_cookie.set(&mut reply, &id, SESSION_TTL);
                reply
            }
        }
    }

    fn verify<'a>(&self, tokens: &'a CoreTokenResponse, nonce: &Nonce) -> Option<&'a str> {
        let id = tokens.id_token()?;
        let verifier = self.client.id_token_verifier();
        let claims = id.claims(&verifier, nonce).ok()?;
        if claims
            .authorized_party()
            .is_some_and(|id| id != self.client.client_id())
            || SystemTime::from(claims.issue_time()) > SystemTime::now() + Duration::from_secs(60)
        {
            return None;
        }
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                tokens.access_token(),
                id.signing_alg().ok()?,
                id.signing_key(&verifier).ok()?,
            )
            .ok()?;
            if actual != *expected {
                return None;
            }
        }
        let subject = claims.subject().as_str();
        valid_subject(subject).then_some(subject)
    }

    async fn token(&self, req: Request) -> Reply {
        let mime = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        if !mime.is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case("application/json")
        }) {
            return text(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Expected application/json",
            );
        }
        let body = match Limited::new(req.into_body(), 2048).collect().await {
            Ok(body) => body.to_bytes(),
            Err(err) if err.is::<LengthLimitError>() => {
                return text(StatusCode::PAYLOAD_TOO_LARGE, "Login request too large");
            }
            Err(_) => return text(StatusCode::BAD_REQUEST, "Could not read login request"),
        };
        let Ok(Exchange { code, verifier }) = serde_json::from_slice(&body) else {
            return text(
                StatusCode::BAD_REQUEST,
                "Expected a login code and verifier",
            );
        };
        let Some(grant) = self.grants.take(&code).filter(|grant| {
            (43..=128).contains(&verifier.len())
                && verifier
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
                && hash(&verifier) == grant.challenge
        }) else {
            return text(
                StatusCode::BAD_REQUEST,
                "Invalid or expired code or verifier",
            );
        };
        match self.bearers.issue(grant.subject) {
            Some(token) => text(StatusCode::OK, token),
            None => busy(),
        }
    }

    fn logout(&self, headers: &HeaderMap) -> Reply {
        if headers
            .get("sec-fetch-site")
            .is_some_and(|site| site != "same-origin")
        {
            return text(StatusCode::FORBIDDEN, "Sign out from the dashboard");
        }
        let mut reply = redirect("/signed-out");
        if let Some(id) = self.session_cookie.get(headers) {
            self.sessions.take(id);
            self.session_cookie.set(&mut reply, "", Duration::ZERO);
        }
        self.state_cookie.set(&mut reply, "", Duration::ZERO);
        reply
    }
}

fn endpoint(url: &Url) -> bool {
    secure(url) && url.username().is_empty() && url.password().is_none() && url.fragment().is_none()
}

fn valid_subject(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 255 && id.is_ascii()
}

impl Publisher {
    fn parse(query: &str) -> Option<Self> {
        let mut challenge = None;
        let mut port = None;
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            match name.as_ref() {
                "challenge" if challenge.is_none() => {
                    let mut key = [0; 32];
                    let size = URL_SAFE_NO_PAD
                        .decode_slice(value.as_bytes(), &mut key)
                        .ok()?;
                    if size != key.len() {
                        return None;
                    }
                    challenge = Some(key);
                }
                "port" if port.is_none() => {
                    let number = value.parse::<u16>().ok()?;
                    if number < 1024 {
                        return None;
                    }
                    port = Some(number);
                }
                _ => return None,
            }
        }
        Some(Self {
            challenge: challenge?,
            port,
        })
    }

    fn complete(self, code: String) -> Reply {
        let Some(port) = self.port else {
            return text(StatusCode::OK, code);
        };
        // Only the port comes from the client. Never accept a redirect URL.
        let challenge = URL_SAFE_NO_PAD.encode(self.challenge);
        redirect(&format!(
            "http://127.0.0.1:{port}/callback/{challenge}?code={code}"
        ))
    }
}

#[derive(Clone, Copy)]
struct Cookie(&'static str);

impl Cookie {
    fn get(self, headers: &HeaderMap) -> Option<&str> {
        let mut found = None;
        for header in headers.get_all(COOKIE) {
            for pair in header.to_str().ok()?.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=')
                    && name == self.0
                    && found.replace(value).is_some()
                {
                    return None;
                }
            }
        }
        found
    }

    fn set(self, reply: &mut Reply, value: &str, ttl: Duration) {
        let secure = if self.0.starts_with("__Host-") {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
            self.0,
            ttl.as_secs(),
        );
        let mut header = HeaderValue::from_maybe_shared(Bytes::from(cookie))
            .expect("Cookie values use base64url");
        header.set_sensitive(true);
        reply.headers_mut().append(SET_COOKIE, header);
    }
}

fn redirect(path: &str) -> Reply {
    let mut reply = text(StatusCode::SEE_OTHER, "");
    reply.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(path).expect("Redirect paths contain only URL-safe characters"),
    );
    reply
}

fn method_not_allowed(method: &'static str) -> Reply {
    let mut reply = text(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    reply
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(method));
    reply
}

fn busy() -> Reply {
    text(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many active logins. Try again later.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_only_accepts_a_single_local_port() {
        let challenge = URL_SAFE_NO_PAD.encode([42; 32]);
        let query = format!("challenge={challenge}");
        for invalid in [
            "port=0",
            "port=443",
            "port=65536",
            "port=3000&port=4000",
            "port=3000@outside.example",
            "port=3000&redirect_uri=https://outside.example",
        ] {
            assert!(Publisher::parse(&format!("{query}&{invalid}")).is_none());
        }

        let login = Publisher::parse(&format!("{query}&port=3000")).unwrap();
        let reply = login.complete("test-code".into());
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            reply.headers()[LOCATION],
            format!("http://127.0.0.1:3000/callback/{challenge}?code=test-code")
        );

        let manual = Publisher::parse(&query)
            .unwrap()
            .complete("test-code".into());
        assert_eq!(manual.status(), StatusCode::OK);
        assert!(!manual.headers().contains_key(LOCATION));
    }
}
