use std::path::{Path, PathBuf};
use std::{fs, io};

use figment::Figment;
use figment::error::Kind;
use figment::providers::{Env, Format, Json, Serialized, Toml, Yaml};
use serde::de::DeserializeOwned;
use snafu::{ResultExt, Snafu, ensure};
use url::Url;

use crate::transport::{Error as TransportError, origin, secure};

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Use a .json, .yaml, .yml or .toml configuration file: {}", path.display()))]
    Format { path: PathBuf },

    #[snafu(display("Cannot read the configuration file: {}", path.display()))]
    ReadConfig { path: PathBuf, source: io::Error },

    #[snafu(display("Cannot parse the configuration file: {}", path.display()))]
    ParseConfig { path: PathBuf },

    #[snafu(display("Missing configuration field: {field}"))]
    Missing { field: String },

    #[snafu(display("Invalid configuration field: {field}"))]
    Invalid { field: String },

    #[snafu(display("Invalid relay origin"))]
    Relay { source: TransportError },

    #[snafu(display("Use HTTPS for the relay outside loopback"))]
    InsecureRelay,
}

fn file<F: Format>(path: &Path) -> Result<Figment, Error> {
    let text = fs::read_to_string(path).context(ReadConfigSnafu { path })?;
    Ok(Figment::from(F::string(&text)))
}

/// Load the selected file, then environment variables, then explicit arguments.
/// Each entry maps a configuration key to an environment variable and an
/// optional argument. Missing files, invalid fields and missing required
/// settings return an error.
pub fn load<T: DeserializeOwned, const N: usize>(
    path: Option<&Path>,
    settings: [(&str, &str, Option<String>); N],
) -> Result<T, Error> {
    let mut sources = match path {
        None => Figment::new(),
        Some(path) => match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => file::<Json>(path)?,
            Some("yaml" | "yml") => file::<Yaml>(path)?,
            Some("toml") => file::<Toml>(path)?,
            _ => return FormatSnafu { path }.fail(),
        },
    };

    // Do not let the environment provider interpret credentials as numbers or
    // booleans.
    let names = settings.each_ref().map(|(_, name, _)| *name);
    for (name, value) in Env::raw().only(&names).iter() {
        if let Some((key, ..)) = settings
            .iter()
            .find(|(_, var, _)| name.as_str().eq_ignore_ascii_case(var))
        {
            sources = sources.merge(Serialized::default(key, value));
        }
    }
    for (key, _, value) in settings {
        if let Some(value) = value {
            sources = sources.merge(Serialized::default(key, value));
        }
    }

    // Parser diagnostics can contain a complete line with a client secret.
    match sources.extract() {
        Ok(config) => Ok(config),
        Err(error) => {
            let mut fields = error.path;
            match error.kind {
                Kind::MissingField(name) => {
                    fields.push(name.into_owned());
                    MissingSnafu {
                        field: fields.join("."),
                    }
                    .fail()
                }
                Kind::UnknownField(name, _) => InvalidSnafu { field: name }.fail(),
                _ if fields.is_empty() => match path {
                    Some(path) => ParseConfigSnafu { path }.fail(),
                    None => InvalidSnafu {
                        field: "environment",
                    }
                    .fail(),
                },
                _ => InvalidSnafu {
                    field: fields.join("."),
                }
                .fail(),
            }
        }
    }
}

/// Reject credentials, paths and remote relay origins without TLS.
pub fn relay(value: &str) -> Result<Url, Error> {
    let url = origin(value).context(RelaySnafu)?;
    ensure!(secure(&url), InsecureRelaySnafu);
    Ok(url)
}
