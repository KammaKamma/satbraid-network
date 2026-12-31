//! The command-line surface around the stdio server.

use std::process::{Command, Output, Stdio};

fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_satbraid-mcp"));
    command.args(args).stdin(Stdio::null());
    for (name, _) in std::env::vars() {
        if name.starts_with("SATBRAID_") {
            command.env_remove(name);
        }
    }
    command
        .envs(env.iter().copied())
        .output()
        .expect("failed to run satbraid-mcp")
}

#[test]
fn version_and_unknown_arguments() {
    let version = run(&["--version"], &[]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("satbraid-mcp ", env!("CARGO_PKG_VERSION"))
    );
    assert!(!run(&["--nonsense"], &[]).status.success());
}

#[test]
fn print_config_carries_settings_but_never_the_inline_secret() {
    let secret = "11".repeat(32);
    let output = run(
        &["print-config"],
        &[
            ("SATBRAID_NOSTR_SECRET", &secret),
            ("SATBRAID_NOSTR_PROFILE", "local-only"),
        ],
    );
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains(&secret));
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("not JSON");
    let server = &parsed["mcpServers"]["satbraid-market"];
    assert_eq!(server["env"]["SATBRAID_NOSTR_PROFILE"], "local-only");
    assert!(server["command"].as_str().is_some_and(|c| !c.is_empty()));
}

#[test]
fn a_broken_nostr_configuration_is_fatal_and_an_absent_one_is_not() {
    assert!(run(&[], &[]).status.success());
    let broken = run(&[], &[("SATBRAID_NOSTR_PROFILE", "local-only")]);
    assert!(!broken.status.success());
    assert!(String::from_utf8_lossy(&broken.stderr).contains("configured but unusable"));
}
