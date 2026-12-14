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

    #[snafu(display("Cannot read the credential. Run tamesu login for this relay"))]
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

    #[snafu(display("Login failed ({status}). Start again with tamesu login"))]
    Denied { status: http::StatusCode },

    #[snafu(display("Cannot store the credential in {}", dir.display()))]
    Store { dir: PathBuf, source: io::Error },

    #[snafu(display("Cannot replace the stored credential"))]
    Persist { source: tempfile::PersistError },
}

fn path(relay: &Url) -> Result<PathBuf, Error> {
    let dirs = ProjectDirs::from("", "", "tamesu").context(NoDirectorySnafu)?;
    let name = URL_SAFE_NO_PAD.encode(Sha256::digest(relay.as_str()));
    Ok(dirs.config_dir().join(name))
}

pub(super) fn load(relay: &Url) -> Result<String, Error> {
    fs::read_to_string(path(relay)?).context(ReadSnafu)
}

pub(super) async fn run(relay: &Url) -> Result<(), Error> {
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
    let path = path(relay)?;
    let dir = path
        .parent()
        .expect("The credential path includes a file name");
    fs::create_dir_all(dir).context(StoreSnafu { dir })?;
    let mut file = NamedTempFile::new_in(dir).context(StoreSnafu { dir })?;
    file.write_all(response.body())
        .context(StoreSnafu { dir })?;
    file.persist(path).context(PersistSnafu)?;
    println!("Signed in to {relay}");
    Ok(())
}
