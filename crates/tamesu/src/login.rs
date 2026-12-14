use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use directories::ProjectDirs;
use http::Request;
use serde_json::json;
use sha2::{Digest, Sha256};
use snafu::{OptionExt, ResultExt, Snafu, ensure};
use tamesu_core::{TransportError, fetch};
use tempfile::NamedTempFile;
use url::Url;

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(display("Cannot find the configuration directory"))]
    NoDirectory,

    #[snafu(display("Cannot reach the relay"))]
    Probe { source: TransportError },

    #[snafu(display("Unexpected relay response ({status})"))]
    Unexpected { status: http::StatusCode },

    #[snafu(display("Cannot read the saved relay. Run tamesu login <URL>"))]
    Relay { source: io::Error },

    #[snafu(display("Cannot read the credential. Run tamesu login <URL> for this relay"))]
    Read { source: io::Error },

    #[snafu(display("Cannot write the login prompt"))]
    Prompt { source: io::Error },

    #[snafu(display("Cannot read the one-time code"))]
    Code { source: io::Error },

    #[snafu(display("Cannot encode the login request"))]
    Encode { source: serde_json::Error },

    #[snafu(display("Cannot construct the login request"))]
    Request { source: http::Error },

    #[snafu(display("Cannot exchange the login code"))]
    Exchange { source: TransportError },

    #[snafu(display("Login failed ({status}). Start again with tamesu login <URL>"))]
    Denied { status: http::StatusCode },

    #[snafu(display("Cannot store the credential in {}", dir.display()))]
    Store { dir: PathBuf, source: io::Error },

    #[snafu(display("Cannot replace the stored credential"))]
    Persist { source: tempfile::PersistError },
}

fn directory() -> Result<PathBuf, Error> {
    let dirs = ProjectDirs::from("", "", "tamesu").context(NoDirectorySnafu)?;
    Ok(dirs.config_dir().to_owned())
}

fn credential(relay: &Url) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(relay.as_str()))
}

pub(super) fn last_relay() -> Result<String, Error> {
    fs::read_to_string(directory()?.join("relay")).context(RelaySnafu)
}

pub(super) fn load(relay: &Url) -> Result<String, Error> {
    fs::read_to_string(directory()?.join(credential(relay))).context(ReadSnafu)
}

pub(super) async fn run(relay: &Url) -> Result<(), Error> {
    // The dashboard rejects anonymous stats requests without starting an OIDC
    // session.
    let probe = Request::get(format!("{relay}stats"))
        .body(Vec::new())
        .context(RequestSnafu)?;
    let status = fetch(probe).await.context(ProbeSnafu)?.status();
    ensure!(
        status == http::StatusCode::UNAUTHORIZED,
        UnexpectedSnafu { status }
    );

    let verifier = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
    println!("Open this URL in your browser:\n{relay}auth/login?challenge={challenge}");
    eprint!("Paste the one-time code: ");
    io::stderr().flush().context(PromptSnafu)?;
    let mut code = String::new();
    io::stdin().read_line(&mut code).context(CodeSnafu)?;
    let request = Request::post(format!("{relay}auth/token"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_vec(&json!({"code": code.trim(), "verifier": verifier}))
                .context(EncodeSnafu)?,
        )
        .context(RequestSnafu)?;
    let response = fetch(request).await.context(ExchangeSnafu)?;
    ensure!(
        response.status() == 200,
        DeniedSnafu {
            status: response.status()
        }
    );
    let dir = directory()?;
    let dir = dir.as_path();
    fs::create_dir_all(dir).context(StoreSnafu { dir })?;
    for (path, value) in [
        (dir.join(credential(relay)), response.body().as_slice()),
        (dir.join("relay"), relay.as_str().as_bytes()),
    ] {
        let mut file = NamedTempFile::new_in(dir).context(StoreSnafu { dir })?;
        file.write_all(value).context(StoreSnafu { dir })?;
        file.persist(path).context(PersistSnafu)?;
    }
    println!("Signed in to {relay}");
    Ok(())
}
