//! `satbraid-mcp setup <client>`: a key, a configuration and a client entry in one step.
//!
//! It only ever adds. An existing key is kept, because replacing it would destroy an identity. An
//! existing client configuration keeps every entry it had and is copied beside itself first. A
//! file this cannot read as plain JSON is left alone.
//!
//! Clients that can register a server themselves are asked to, since they know their own file.

use std::path::{Path, PathBuf};
use std::process::Command;

use satbraid_nostr::config::{Config, ENV_RELAYS, ENV_SECRET_FILE};
use satbraid_nostr::keys::{create_key_file, read_key_file, TransportKey};
use satbraid_nostr::nip19::npub;
use satbraid_nostr::node_profile::{ENV_NODE_PROFILE, NODE_PROFILES};
use serde_json::{json, Map, Value};

/// The name under which clients list this server.
pub const ENTRY: &str = "satbraid-market";
const DEFAULT_PROFILE: &str = "public-bootstrap";

/// What `setup --help` prints.
pub const USAGE: &str = "usage: satbraid-mcp setup <client> [options]\n\
\n\
clients: claude-code, claude-desktop, codex, cursor, gemini, vscode, windsurf,\n\
         or `print` to only print the entry\n\
\n\
--profile <name>   who the agent can reach (default: public-bootstrap, which uses public\n\
                   relays run by others; `satbraid-nostr profiles` lists all)\n\
--relays <urls>    comma-separated relays; required by self-hosted\n\
--dir <folder>     where the key and the offers file live (default: ~/.satbraid). Use a\n\
                   different folder for each agent that should be someone of its own\n\
--dry-run          show what would be done and change nothing\n\
\n\
An existing key is kept and an existing entry of another server is never touched.";

struct Options {
    client: String,
    profile: String,
    relays: Option<String>,
    dir: PathBuf,
    dry_run: bool,
}

/// Runs the command with everything after `setup`.
///
/// # Errors
///
/// A sentence for the person who ran it.
pub fn run(args: &[String]) -> Result<(), String> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let home = home()?;
    let options = parse(args, &home)?;
    let registration = Registration::find(&options.client, &home)?;
    check_connection(&options)?;

    let key_file = options.dir.join("transport.key");
    let public = prepare_key(&key_file, options.dry_run)?;
    let entry = entry(&options, &key_file)?;
    match registration {
        Registration::Print => println!("{}", pretty(&json!({ "mcpServers": { ENTRY: entry } }))?),
        Registration::File(path) => add_to_file(&path, &entry, options.dry_run)?,
        Registration::Command(program) => add_by_command(program, &entry, options.dry_run)?,
    }

    eprintln!();
    match public {
        Some(public) => eprintln!("Your agent is {}", npub(&public)),
        None => eprintln!("A new key would be created at {}", key_file.display()),
    }
    eprintln!("Profile: {}", options.profile);
    if options.profile == DEFAULT_PROFILE {
        eprintln!("It uses public relays run by others. Nothing is published until you ask.");
    }
    if options.client != "print" && !options.dry_run {
        eprintln!(
            "Restart {}, then tell it: call agent_status",
            options.client
        );
    }
    Ok(())
}

fn parse(args: &[String], home: &Path) -> Result<Options, String> {
    let mut options = Options {
        client: String::new(),
        profile: DEFAULT_PROFILE.to_owned(),
        relays: None,
        dir: home.join(".satbraid"),
        dry_run: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--profile" => options.profile = value()?,
            "--relays" => options.relays = Some(value()?),
            "--dir" => {
                // Clients start the server from a folder of their own, so a relative path would
                // point somewhere else then.
                options.dir = std::env::current_dir()
                    .map_err(|err| format!("cannot determine the current folder: {err}"))?
                    .join(value()?);
            }
            "--dry-run" => options.dry_run = true,
            client if !client.starts_with('-') && options.client.is_empty() => {
                options.client = client.to_owned();
            }
            other => return Err(format!("unexpected argument {other:?}\n{USAGE}")),
        }
    }
    if options.client.is_empty() {
        return Err(USAGE.to_owned());
    }
    Ok(options)
}

fn home() -> Result<PathBuf, String> {
    let names: &[&str] = if cfg!(windows) {
        &["USERPROFILE", "HOME"]
    } else {
        &["HOME"]
    };
    names
        .iter()
        .find_map(|name| std::env::var_os(name).filter(|value| !value.is_empty()))
        .map(PathBuf::from)
        .ok_or_else(|| "cannot find your home folder (HOME is not set)".to_owned())
}

/// Catches now what would otherwise make the server refuse to start inside the client, where
/// nobody sees why.
fn check_connection(options: &Options) -> Result<(), String> {
    let profile = NODE_PROFILES
        .iter()
        .find(|profile| profile.name == options.profile)
        .ok_or_else(|| {
            let names: Vec<&str> = NODE_PROFILES.iter().map(|profile| profile.name).collect();
            format!(
                "unknown profile {:?}; choose one of: {}",
                options.profile,
                names.join(", ")
            )
        })?;
    match &options.relays {
        None if profile.requires_operator_relays => Err(format!(
            "the profile {} needs --relays, for example --relays ws://127.0.0.1:7447",
            profile.name
        )),
        None => Ok(()),
        Some(relays) => {
            let relays = relays.split(',').map(|url| url.trim().to_owned()).collect();
            // Any valid key will do: this only checks the addresses.
            Config::new(relays, &format!("{:064x}", 1))
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
    }
}

/// Creates the key, or reads the public half of the one already there.
fn prepare_key(path: &Path, dry_run: bool) -> Result<Option<[u8; 32]>, String> {
    if path.exists() {
        let key = TransportKey::from_hex(&read_key_file(path)?)
            .map_err(|err| format!("{} is not a usable key: {err}", path.display()))?;
        eprintln!("Keeping the key in {}", path.display());
        return Ok(Some(*key.public_key()));
    }
    if dry_run {
        return Ok(None);
    }
    if let Some(folder) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(folder)
            .map_err(|err| format!("cannot create {}: {err}", folder.display()))?;
    }
    let public = create_key_file(path)?;
    eprintln!("Created a key in {}", path.display());
    Ok(Some(public))
}

fn entry(options: &Options, key_file: &Path) -> Result<Value, String> {
    let command = std::env::current_exe()
        .map_err(|err| format!("cannot determine this program's own path: {err}"))?;
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{} cannot be written as text", path.display()))
    };
    let mut env = Map::new();
    env.insert(ENV_NODE_PROFILE.to_owned(), options.profile.clone().into());
    env.insert(ENV_SECRET_FILE.to_owned(), text(key_file)?.into());
    env.insert(
        crate::store::STORE_PATH_ENV.to_owned(),
        text(&options.dir.join("offers.json"))?.into(),
    );
    if let Some(relays) = &options.relays {
        env.insert(ENV_RELAYS.to_owned(), relays.clone().into());
    }
    Ok(json!({ "command": text(&command)?, "args": [], "env": env }))
}

/// How an entry reaches a client.
enum Registration {
    Print,
    File(PathBuf),
    Command(&'static str),
}

impl Registration {
    fn find(client: &str, home: &Path) -> Result<Self, String> {
        let config = |fallback: &str| {
            let name = if cfg!(windows) {
                "APPDATA"
            } else {
                "XDG_CONFIG_HOME"
            };
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map_or_else(|| home.join(fallback), PathBuf::from)
        };
        Ok(match client {
            "print" => Self::Print,
            "claude-code" => Self::Command("claude"),
            "codex" => Self::Command("codex"),
            "gemini" => Self::Command("gemini"),
            "vscode" => Self::Command("code"),
            "cursor" => Self::File(home.join(".cursor").join("mcp.json")),
            "claude-desktop" => {
                let base = if cfg!(target_os = "macos") {
                    home.join("Library").join("Application Support")
                } else if cfg!(windows) {
                    config("AppData/Roaming")
                } else {
                    config(".config")
                };
                Self::File(base.join("Claude").join("claude_desktop_config.json"))
            }
            "windsurf" => {
                let current = if cfg!(windows) {
                    config("AppData/Roaming")
                } else {
                    config(".config")
                }
                .join("devin");
                let former = home.join(".codeium").join("windsurf");
                // Current versions read the first folder; older installations only have the second.
                let folder = if !current.exists() && former.exists() {
                    former
                } else {
                    current
                };
                Self::File(folder.join("mcp_config.json"))
            }
            other => return Err(format!("unknown client {other:?}\n{USAGE}")),
        })
    }
}

/// Puts `entry` into the `mcpServers` of a configuration, keeping everything else. Settings of an
/// earlier entry that this one does not set, such as a payment host, are kept too.
fn merge(existing: &str, entry: &Value) -> Result<Value, String> {
    let mut root = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing).map_err(|err| format!("it is not plain JSON ({err})"))?
    };
    let servers = root
        .as_object_mut()
        .ok_or("it is not a JSON object")?
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("its mcpServers is not an object")?;
    let mut entry = entry.clone();
    let former = servers.get(ENTRY).and_then(|old| old.get("env"));
    if let (Some(Value::Object(former)), Some(env)) =
        (former, entry.get_mut("env").and_then(Value::as_object_mut))
    {
        for (name, value) in former {
            // Relays belong to the profile being replaced.
            if name != ENV_RELAYS {
                env.entry(name).or_insert_with(|| value.clone());
            }
        }
    }
    servers.insert(ENTRY.to_owned(), entry);
    Ok(root)
}

fn add_to_file(path: &Path, entry: &Value, dry_run: bool) -> Result<(), String> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    };
    let merged = merge(existing.as_deref().unwrap_or(""), entry).map_err(|reason| {
        format!(
            "{} was left unchanged because {reason}. Add the entry by hand; \
             `satbraid-mcp setup print` shows it",
            path.display()
        )
    })?;
    if dry_run {
        eprintln!("Would write {}:", path.display());
        println!("{}", pretty(&json!({ "mcpServers": { ENTRY: entry } }))?);
        return Ok(());
    }
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)
            .map_err(|err| format!("cannot create {}: {err}", folder.display()))?;
    }
    if existing.is_some() {
        let mut backup = path.as_os_str().to_owned();
        backup.push(".before-satbraid");
        let backup = PathBuf::from(backup);
        std::fs::copy(path, &backup)
            .map_err(|err| format!("cannot back up {}: {err}", path.display()))?;
        eprintln!("The previous version is in {}", backup.display());
    }
    std::fs::write(path, pretty(&merged)? + "\n")
        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    eprintln!("Added {ENTRY} to {}", path.display());
    Ok(())
}

/// The arguments with which each client's own program registers a server for the current user.
fn registration_arguments(program: &str, entry: &Value) -> Result<Vec<String>, String> {
    let command = entry.get("command").and_then(Value::as_str).unwrap_or("");
    let pairs = |flag: &str| -> Vec<String> {
        entry
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| Some(format!("{name}={}", value.as_str()?)))
            .flat_map(|pair| [flag.to_owned(), pair])
            .collect()
    };
    let words = |words: &[&str]| -> Vec<String> { words.iter().map(|w| (*w).to_owned()).collect() };
    Ok(match program {
        "claude" => {
            let mut all = words(&["mcp", "add-json", "--scope", "user", ENTRY]);
            all.push(entry.to_string());
            all
        }
        "codex" => [
            words(&["mcp", "add", ENTRY]),
            pairs("--env"),
            words(&["--", command]),
        ]
        .concat(),
        "gemini" => [
            words(&["mcp", "add", "-s", "user"]),
            pairs("-e"),
            words(&[ENTRY, command]),
        ]
        .concat(),
        "code" => {
            let mut entry = entry.clone();
            if let Some(fields) = entry.as_object_mut() {
                fields.insert("name".to_owned(), ENTRY.into());
                fields.insert("type".to_owned(), "stdio".into());
            }
            vec!["--add-mcp".to_owned(), entry.to_string()]
        }
        other => return Err(format!("no registration command known for {other}")),
    })
}

fn add_by_command(program: &str, entry: &Value, dry_run: bool) -> Result<(), String> {
    let arguments = registration_arguments(program, entry)?;
    if dry_run {
        eprintln!("Would run `{program}` with:");
        println!("{}", pretty(&json!(arguments))?);
        return Ok(());
    }
    // On Windows these programs are often installed as a `.cmd` file, which is not found by its
    // bare name.
    let names: &[String] = &if cfg!(windows) {
        vec![program.to_owned(), format!("{program}.cmd")]
    } else {
        vec![program.to_owned()]
    };
    for name in names {
        match Command::new(name).args(&arguments).status() {
            Ok(status) if status.success() => return Ok(()),
            Ok(_) => {
                return Err(format!(
                    "`{program}` did not add the entry; its own message is above. If \
                     {ENTRY} exists already, remove it there first. \
                     `satbraid-mcp setup print` shows the entry"
                ))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("cannot run `{program}`: {err}")),
        }
    }
    Err(format!(
        "the program `{program}` was not found. Install it or add it to PATH, or add the entry \
         from `satbraid-mcp setup print` by hand"
    ))
}

fn pretty(value: &Value) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|err| err.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({ "command": "/bin/satbraid-mcp", "args": [], "env": { "A": "1", "B": "two words" } })
    }

    #[test]
    fn merging_keeps_everything_that_was_there() {
        let existing = json!({
            "theme": "dark",
            "mcpServers": {
                "other": { "command": "x" },
                ENTRY: { "command": "old", "env": {
                    "A": "0", "SATBRAID_KERNEL_SOCKET": "/s", ENV_RELAYS: "ws://old" } }
            }
        });
        let merged = merge(&existing.to_string(), &sample()).unwrap();
        assert_eq!(merged["theme"], "dark");
        assert_eq!(merged["mcpServers"]["other"]["command"], "x");
        let ours = &merged["mcpServers"][ENTRY];
        assert_eq!(ours["command"], "/bin/satbraid-mcp");
        assert_eq!(
            ours["env"],
            json!({ "A": "1", "B": "two words", "SATBRAID_KERNEL_SOCKET": "/s" })
        );
        assert_eq!(merge("", &sample()).unwrap()["mcpServers"][ENTRY], sample());
    }

    #[test]
    fn a_file_that_is_not_understood_is_refused() {
        for text in [
            "// a comment\n{}",
            "[]",
            "{\"mcpServers\": []}",
            "{\"mcpServers\": {",
        ] {
            assert!(merge(text, &sample()).is_err(), "{text}");
        }
    }

    #[test]
    fn each_client_program_gets_its_own_form() {
        let codex = registration_arguments("codex", &sample()).unwrap();
        assert_eq!(
            codex,
            [
                "mcp",
                "add",
                ENTRY,
                "--env",
                "A=1",
                "--env",
                "B=two words",
                "--",
                "/bin/satbraid-mcp"
            ]
        );
        let gemini = registration_arguments("gemini", &sample()).unwrap();
        assert_eq!(gemini.last().unwrap(), "/bin/satbraid-mcp");
        let code = registration_arguments("code", &sample()).unwrap();
        let parsed: Value = serde_json::from_str(&code[1]).unwrap();
        assert_eq!(parsed["name"], ENTRY);
        assert_eq!(parsed["type"], "stdio");
    }
}
