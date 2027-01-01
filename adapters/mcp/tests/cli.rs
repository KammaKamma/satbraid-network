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

#[test]
fn setup_creates_a_key_once_and_keeps_other_entries() {
    let home = std::env::temp_dir().join(format!("satbraid-setup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let config = home.join(".cursor").join("mcp.json");
    std::fs::create_dir_all(config.parent().expect("has a parent")).expect("folder");
    std::fs::write(&config, r#"{"mcpServers":{"other":{"command":"x"}}}"#).expect("write");
    let home_text = home.to_str().expect("utf-8");
    let env = [("HOME", home_text), ("USERPROFILE", home_text)];
    let setup = |args: &[&str]| run(&[&["setup", "cursor"], args].concat(), &env);

    let dry = setup(&["--dry-run"]);
    assert!(dry.status.success());
    assert!(!home.join(".satbraid").exists());

    // Mistakes are reported before anything is created.
    for args in [
        &["--profile", "nope"][..],
        &["--profile", "self-hosted"],
        &["--relays", "http://x"],
        &["--relays"],
        &["--nonsense"],
    ] {
        assert!(!setup(args).status.success(), "{args:?}");
    }
    assert!(!home.join(".satbraid").exists());

    let local = ["--profile", "local-only", "--relays", "ws://127.0.0.1:1"];
    let first = setup(&local);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let key_file = home.join(".satbraid").join("transport.key");
    let key = std::fs::read_to_string(&key_file).expect("key");
    assert!(setup(&local).status.success());
    assert_eq!(std::fs::read_to_string(&key_file).expect("key"), key);
    for output in [&first.stdout, &first.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(key.trim()));
    }

    let text = std::fs::read_to_string(&config).expect("config");
    assert!(!text.contains(key.trim()));
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(parsed["mcpServers"]["other"]["command"], "x");
    let entry = &parsed["mcpServers"]["satbraid-market"];
    // What was written must actually start.
    let env: Vec<(&str, &str)> = entry["env"]
        .as_object()
        .expect("env")
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str().expect("text")))
        .collect();
    assert!(run(&[], &env).status.success());
    std::fs::remove_dir_all(&home).expect("cleanup");
}
