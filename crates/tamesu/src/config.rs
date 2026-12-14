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

    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Sign in to the relay with OpenID Connect.
    Login {
        url: String,

        /// Paste the login code when the browser runs on another computer.
        #[arg(long)]
        manual: bool,
    },

    /// Open a public tunnel to a fixed origin (TAMESU_TARGET).
    Share {
        target: Option<String>,

        /// Override the last relay used to sign in.
        #[arg(long)]
        relay: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay: Option<String>,
    target: Option<String>,
}

pub(super) enum Command {
    Login { relay: Url, manual: bool },
    Share { relay: Url, target: Url },
}

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(transparent)]
    Settings { source: config::Error },

    #[snafu(transparent)]
    SavedRelay { source: crate::login::Error },

    #[snafu(display("Specify a target URL with tamesu share, TAMESU_TARGET or the target field"))]
    MissingTarget,

    #[snafu(display("Invalid target origin"))]
    Target { source: TransportError },
}

pub(super) fn load() -> Result<Command, Error> {
    let args = Options::parse();
    let (relay, target) = match args.command {
        Action::Login { url, manual } => {
            return Ok(Command::Login {
                relay: config::relay(&url)?,
                manual,
            });
        }
        Action::Share { relay, target } => (relay, target),
    };
    let settings: Config = config::load(
        args.config.as_deref(),
        [
            ("relay", "TAMESU_RELAY", relay),
            ("target", "TAMESU_TARGET", target),
        ],
    )?;
    let target = settings.target.as_deref().context(MissingTargetSnafu)?;
    let target = origin(target).context(TargetSnafu)?;
    let relay = match settings.relay {
        Some(url) => config::relay(&url)?,
        None => config::relay(&crate::login::last_relay()?)?,
    };
    Ok(Command::Share { relay, target })
}
