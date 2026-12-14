use std::num::NonZeroU16;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use snafu::{OptionExt, ResultExt, Snafu};
use tamesu_core::{TransportError, config, origin, wire};
use url::Url;

#[derive(Parser)]
#[command(about = "Share a local service, file or directory through a Tamesu relay")]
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

    /// Share an HTTP service at a URL or :PORT (TAMESU_TARGET).
    Share {
        target: Option<String>,

        #[command(flatten)]
        options: Publish,
    },

    /// Serve a file or directory through a public tunnel.
    Serve {
        path: PathBuf,

        #[command(flatten)]
        options: Publish,
    },
}

#[derive(Args)]
struct Publish {
    /// Override the last relay used to sign in.
    #[arg(long)]
    relay: Option<String>,

    /// Use this name instead of a random tunnel ID.
    #[arg(long)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay: Option<String>,
    target: Option<String>,
    name: Option<String>,
}

pub(super) enum Command {
    Login {
        relay: Url,
        manual: bool,
    },
    Publish {
        relay: Url,
        source: Source,
        name: Option<String>,
    },
}

pub(super) enum Source {
    Http(Url),
    Files(PathBuf),
}

#[derive(Debug, Snafu)]
pub(super) enum Error {
    #[snafu(transparent)]
    Settings { source: config::Error },

    #[snafu(transparent)]
    SavedRelay { source: crate::login::Error },

    #[snafu(display("Specify a target URL with tamesu share, TAMESU_TARGET or the target field"))]
    MissingTarget,

    #[snafu(display("Use :PORT with a port from 1 to 65535"))]
    InvalidPort,

    #[snafu(display(
        "Use 1 to 64 letters, digits, hyphens or underscores and avoid reserved relay names"
    ))]
    InvalidName,

    #[snafu(display("Invalid target origin"))]
    Target { source: TransportError },
}

fn target_url(value: &str) -> Result<Url, Error> {
    if let Some(port) = value.strip_prefix(':') {
        let port = port
            .parse::<NonZeroU16>()
            .ok()
            .filter(|_| port.bytes().all(|b| b.is_ascii_digit()))
            .context(InvalidPortSnafu)?;
        return origin(&format!("http://localhost:{port}")).context(TargetSnafu);
    }
    origin(value).context(TargetSnafu)
}

pub(super) fn load() -> Result<Command, Error> {
    let args = Options::parse();
    let (options, target, path) = match args.command {
        Action::Login { url, manual } => {
            return Ok(Command::Login {
                relay: config::relay(&url)?,
                manual,
            });
        }
        Action::Share { options, target } => (options, target, None),
        Action::Serve { options, path } => (options, None, Some(path)),
    };
    let settings: Config = config::load(
        args.config.as_deref(),
        [
            ("relay", "TAMESU_RELAY", options.relay),
            ("target", "TAMESU_TARGET", target),
            ("name", "TAMESU_NAME", options.name),
        ],
    )?;
    let source = match path {
        Some(path) => Source::Files(path),
        None => Source::Http(target_url(
            settings.target.as_deref().context(MissingTargetSnafu)?,
        )?),
    };
    if let Some(name) = &settings.name
        && !wire::valid_name(name)
    {
        return InvalidNameSnafu.fail();
    }
    let relay = match settings.relay {
        Some(url) => config::relay(&url)?,
        None => config::relay(&crate::login::last_relay()?)?,
    };
    Ok(Command::Publish {
        relay,
        source,
        name: settings.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorthand_only_accepts_a_local_tcp_port() {
        for port in ["1", "80", "3000", "65535"] {
            assert_eq!(
                target_url(&format!(":{port}")).unwrap(),
                target_url(&format!("http://localhost:{port}")).unwrap()
            );
        }
        for value in [":", ":0", ":65536", ":+1", ":80/path", ":80@other.test"] {
            assert!(matches!(target_url(value), Err(Error::InvalidPort)));
        }
    }
}
