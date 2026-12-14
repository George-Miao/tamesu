use std::fs;
use std::process::Command;

fn failure(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(!message.contains("private-value"));
    message
}

#[test]
fn prefer_arguments_then_environment_then_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
        public = "http://remote.test"
        [oidc]
        issuer = "invalid"
        client_secret = "private-value"
    "#,
    )
    .unwrap();
    let mut relay = Command::new(env!("CARGO_BIN_EXE_tamesu_server"));
    relay
        .env_clear()
        .env("TAMESU_CONFIG", path)
        .env("OIDC_CLIENT_ID", "00123");
    assert!(failure(&mut relay).contains("Use HTTPS"));
    relay.env("TAMESU_RELAY", "https://relay.test");
    assert!(failure(&mut relay).contains("Invalid oidc.issuer URL"));
    relay.args(["--public", "https://relay.test/not-an-origin"]);
    assert!(failure(&mut relay).contains("Invalid relay origin"));
}

#[test]
fn distinguish_missing_files_from_invalid_syntax() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.toml");
    let mut relay = Command::new(env!("CARGO_BIN_EXE_tamesu_server"));
    relay.env_clear().arg("--config").arg(&path);
    let cause = fs::read_to_string(&path).unwrap_err();
    let missing = failure(&mut relay);
    assert!(missing.contains("Cannot read"));
    assert!(missing.contains(&cause.to_string()));

    fs::write(&path, "[oidc").unwrap();
    assert!(failure(&mut relay).contains("Cannot parse"));
}

#[test]
fn do_not_print_secret_values_in_parse_or_type_errors() {
    let dir = tempfile::tempdir().unwrap();
    for (file, content, expected) in [
        (
            "relay.toml",
            "[oidc]\nclient_secret = \"private-value",
            "relay.toml",
        ),
        (
            "relay.json",
            r#"{"oidc":{"client_secret":["private-value"]}}"#,
            "oidc.client_secret",
        ),
        (
            "relay.yaml",
            "oidc:\n  client_secret: [private-value]",
            "oidc.client_secret",
        ),
    ] {
        let path = dir.path().join(file);
        fs::write(&path, content).unwrap();
        let mut relay = Command::new(env!("CARGO_BIN_EXE_tamesu_server"));
        relay.env_clear().arg("--config").arg(path);
        assert!(failure(&mut relay).contains(expected));
    }
}
