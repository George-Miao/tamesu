use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde::Deserialize;
use snafu::{OptionExt, ResultExt, Snafu};
use tamesu_core::{TransportError, config, origin};
use url::Url;

#[derive(Parser)]
#[command(about = "Share a local HTTP service through a Tamesu relay")]
struct Options {
    /// JSON, YAML or TOML file. Arguments override environment variables, then
    /// file values.
    #[arg(long, global = true, env = "TAMESU_CONFIG")]
    config: Option<PathBuf>,

    /// Relay origin (TAMESU_RELAY). Default: http://127.0.0.1:8080.
    #[arg(long, global = true)]
    relay: Option<String>,

    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Sign in to the relay with OpenID Connect.
    Login,

    /// Open a public tunnel to a fixed origin (TAMESU_TARGET).
    Share { target: Option<String> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay: Option<String>,
    target: Option<String>,
}

pub(super) enum Command {
    Login { relay: Url },
    Share { relay: Url, target: Url },
}

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(transparent)]
    Settings { source: config::Error },

    #[snafu(display("Specify a target URL with tamesu share, TAMESU_TARGET or the target field"))]
    MissingTarget,

    #[snafu(display("Invalid target origin"))]
    Target { source: TransportError },
}

pub(super) fn load() -> Result<Command, Error> {
    let args = Options::parse();
    let (share, target) = match args.command {
        Action::Login => (false, None),
        Action::Share { target } => (true, target),
    };
    let settings: Config = config::load(
        args.config.as_deref(),
        [
            ("relay", "TAMESU_RELAY", args.relay),
            ("target", "TAMESU_TARGET", target),
        ],
    )?;
    let relay = config::relay(settings.relay.as_deref().unwrap_or("http://127.0.0.1:8080"))?;
    if !share {
        return Ok(Command::Login { relay });
    }
    let target = settings.target.as_deref().context(MissingTargetSnafu)?;
    let target = origin(target).context(TargetSnafu)?;
    Ok(Command::Share { relay, target })
}
