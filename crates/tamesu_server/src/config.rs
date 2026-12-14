use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use serde::Deserialize;
use tamesu_core::config;

#[derive(Parser)]
#[command(about = "Serve the Tamesu dashboard and HTTP tunnels on one port")]
struct Options {
    /// JSON, YAML or TOML file. Arguments override environment variables, then
    /// file values.
    #[arg(long, env = "TAMESU_CONFIG")]
    config: Option<PathBuf>,

    /// Bind address (TAMESU_LISTEN). Default: 127.0.0.1:8080.
    #[arg(long)]
    listen: Option<String>,

    /// Public origin (TAMESU_RELAY). Default: http://127.0.0.1:8080.
    #[arg(long)]
    public: Option<String>,

    /// OIDC issuer URL (OIDC_ISSUER).
    #[arg(long)]
    oidc_issuer: Option<String>,

    /// Client ID for the relay (OIDC_CLIENT_ID).
    #[arg(long)]
    oidc_client_id: Option<String>,

    /// Client secret. Prefer OIDC_CLIENT_SECRET.
    #[arg(long)]
    oidc_client_secret: Option<String>,

    /// Comma-separated subject IDs (OIDC_SUBJECTS). Omit to allow all users of
    /// the issuer.
    #[arg(long)]
    oidc_subjects: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    #[serde(default = "listen")]
    pub listen: SocketAddr,

    #[serde(default = "public")]
    pub public: String,

    pub oidc: Oidc,
}

fn listen() -> SocketAddr {
    ([127, 0, 0, 1], 8080).into()
}

fn public() -> String {
    "http://127.0.0.1:8080".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,

    #[serde(default, deserialize_with = "subjects")]
    pub subjects: Vec<String>,
}

fn subjects<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Subjects {
        List(Vec<String>),
        Csv(String),
    }
    let values = match Subjects::deserialize(deserializer)? {
        Subjects::List(values) => values,
        Subjects::Csv(value) => value.split(',').map(|s| s.trim().to_owned()).collect(),
    };
    if values.is_empty() {
        return Err(serde::de::Error::custom("The subject list cannot be empty"));
    }
    Ok(values)
}

pub(super) fn load() -> Result<Config, config::Error> {
    let args = Options::parse();
    config::load(
        args.config.as_deref(),
        [
            ("listen", "TAMESU_LISTEN", args.listen),
            ("public", "TAMESU_RELAY", args.public),
            ("oidc.issuer", "OIDC_ISSUER", args.oidc_issuer),
            ("oidc.client_id", "OIDC_CLIENT_ID", args.oidc_client_id),
            (
                "oidc.client_secret",
                "OIDC_CLIENT_SECRET",
                args.oidc_client_secret,
            ),
            ("oidc.subjects", "OIDC_SUBJECTS", args.oidc_subjects),
        ],
    )
}
