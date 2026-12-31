//! Command-line front end for the Nostr adapter.
//!
//! Deliberately thin: it reads configuration, builds one domain object, and calls into the
//! library. Every decision that matters lives in the library modules, which are the ones under
//! test — a CLI that grew logic of its own would be logic nothing exercises.
//!
//! ```text
//! satbraid-nostr publish-offer <party-hex> <description> <price-msat>
//! satbraid-nostr withdraw-offer <offer-id-hex>
//! satbraid-nostr list-offers
//! satbraid-nostr quote <offer-id-hex> <party-hex> <amount-msat>
//! satbraid-nostr list-quotes [offer-id-hex]
//! satbraid-nostr keygen <file>     # create a transport key without printing it
//! satbraid-nostr discover          # learn relays via NIP-65
//! satbraid-nostr relays            # the relay book, with per-relay health
//! satbraid-nostr profiles          # what the named node profiles do
//! satbraid-nostr status            # what this agent is actually configured to do
//! ```
//!
//! Relays and the signing key come from `SATBRAID_NOSTR_RELAYS` and `SATBRAID_NOSTR_SECRET`, or
//! from a named posture via `SATBRAID_NOSTR_PROFILE` (`satbraid-nostr profiles` lists them).
//! There is no default relay; see `satbraid_nostr::config`.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use satbraid_nostr::client::{Filter, PublishOutcome, QueryOutcome};
use satbraid_nostr::config::{Config, ENV_SECRET_FILE};
use satbraid_nostr::discovery::{
    active_relays, book_for, collect_recording, discover_relays, needs_discovery, publish_recording,
};
use satbraid_nostr::hex::{decode_hex_32, encode_hex};
use satbraid_nostr::message::{
    current_offers, offer_event, quote_event, quote_from_event, withdrawal_event_with_pubkey,
    KIND_CLASSIFIED_LISTING, KIND_OFFER, KIND_QUOTE,
};
use satbraid_nostr::node_profile::{NodeEnv, ENV_NODE_PROFILE, NODE_PROFILES};
use satbraid_nostr::relay::RelayBook;
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::offer::{Offer, OfferId, Quote};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("satbraid-nostr: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");
    // Answered before any configuration is built: this is the command you reach for precisely
    // when `Config::from_env` is refusing, so requiring a working config first would make it
    // useless exactly when it is needed.
    match command {
        "profiles" => return print_profiles(),
        "--version" | "-V" => {
            println!("satbraid-nostr {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "--help" | "-h" | "help" => {
            println!("{}", usage());
            return Ok(());
        }
        // Needs no configuration by definition: it creates the one value configuration requires.
        "keygen" => {
            let path = args.get(1).ok_or_else(usage)?;
            let public = satbraid_nostr::keys::create_key_file(std::path::Path::new(path))?;
            println!("public key {}", encode_hex(&public));
            eprintln!("secret written to {path}; set {ENV_SECRET_FILE} to that path");
            return Ok(());
        }
        "" => return Err(usage()),
        _ => {}
    }
    let base = Config::from_env().map_err(|err| err.to_string())?;
    let mut book = book_for(&base).map_err(|err| format!("relay book: {err}"))?;

    // One discovery pass before doing anything, when enabled: the relays an agent learned last
    // time and any NIP-65 lists it can reach now decide the set, not the list it started with.
    // Only when the agent does not already have a working set, or when asked outright. Running a
    // NIP-65 sweep before every command costs more than the command.
    let asked = command == "discover";
    if (base.relay_discovery() && needs_discovery(&book)) || asked {
        let learned = discover_relays(&base, &mut book);
        eprintln!("relay discovery: learned {learned} new relay(s) via NIP-65");
    }
    let config = base
        .with_relays(active_relays(&book))
        .map_err(|err| err.to_string())?;
    let result = run_command(command, &args, &config, &mut book);
    if let Err(err) = book.persist() {
        eprintln!("warning: could not persist the relay book: {err}");
    }
    result
}

fn run_command(
    command: &str,
    args: &[String],
    config: &Config,
    book: &mut RelayBook,
) -> Result<(), String> {
    match command {
        "publish-offer" => {
            let (party, description, price) = match args.get(1..4) {
                Some([party, description, price]) => (party, description, price),
                _ => return Err(usage()),
            };
            let party = AgentId::from_bytes(decode_hex_32(party).map_err(|err| err.to_string())?);
            let price = Msat::from_u64(price.parse().map_err(|_| "price must be a number")?);
            // The id is derived from the body, so the offer is self-certifying: whoever receives
            // it can recompute this exact value and compare.
            let id =
                satbraid_protocol::encoding::derive_offer_id(&party, description, price.to_u64())
                    .map_err(|err| err.to_string())?;
            let offer = Offer::new(id, party, description.clone(), price);
            let event = offer_event(&offer, config.key(), now()?)
                .map_err(|err| err.to_string())?
                .sign(config.key())
                .map_err(|err| err.to_string())?;
            let (outcomes, met) = publish_recording(config, book, &event);
            report(&outcomes);
            if !met {
                return Err(format!(
                    "fewer than {} relay(s) accepted the offer",
                    config.min_publish_success()
                ));
            }
            println!("offer {}", encode_hex(offer.id().as_bytes()));
            Ok(())
        }
        "list-offers" => {
            let filter = Filter {
                kinds: vec![KIND_CLASSIFIED_LISTING, KIND_OFFER],
                limit: 100,
                offer_ref: None,
                recipient: None,
                satbraid_only: true,
            };
            let discovery = collect_recording(config, book, &filter);
            report_query(&discovery.relays)?;
            let current = current_offers(&discovery.events);
            for offer in &current.live {
                println!(
                    "{} | party={} | {}msat | {}",
                    encode_hex(offer.id().as_bytes()),
                    encode_hex(offer.offering_party().as_bytes()),
                    offer.price().to_u64(),
                    offer.description()
                );
            }
            for err in &current.rejected {
                eprintln!("skipping an event: {err}");
            }
            Ok(())
        }
        "withdraw-offer" => {
            let offer_id = args.get(1).ok_or_else(usage)?;
            let offer_id =
                OfferId::from_bytes(decode_hex_32(offer_id).map_err(|err| err.to_string())?);
            // One second ahead, so it supersedes an offer published within the current second.
            let event = withdrawal_event_with_pubkey(
                offer_id,
                config.key().public_key(),
                now()?.saturating_add(1),
            )
            .sign(config.key())
            .map_err(|err| err.to_string())?;
            let (outcomes, met) = publish_recording(config, book, &event);
            report(&outcomes);
            if !met {
                return Err(format!(
                    "fewer than {} relay(s) accepted the withdrawal",
                    config.min_publish_success()
                ));
            }
            println!("withdrawn {}", encode_hex(offer_id.as_bytes()));
            Ok(())
        }
        "quote" => {
            let (offer_id, party, amount) = match args.get(1..4) {
                Some([offer_id, party, amount]) => (offer_id, party, amount),
                _ => return Err(usage()),
            };
            let offer_id =
                OfferId::from_bytes(decode_hex_32(offer_id).map_err(|err| err.to_string())?);
            let party = AgentId::from_bytes(decode_hex_32(party).map_err(|err| err.to_string())?);
            let amount = Msat::from_u64(amount.parse().map_err(|_| "amount must be a number")?);
            let id =
                satbraid_protocol::encoding::derive_proposal_id(offer_id, &party, amount.to_u64())
                    .map_err(|err| err.to_string())?;
            let quote = Quote::new(id, offer_id, party, amount);
            let event = quote_event(&quote, config.key(), now()?)
                .map_err(|err| err.to_string())?
                .sign(config.key())
                .map_err(|err| err.to_string())?;
            let (outcomes, met) = publish_recording(config, book, &event);
            report(&outcomes);
            if !met {
                return Err(format!(
                    "fewer than {} relay(s) accepted the quote",
                    config.min_publish_success()
                ));
            }
            println!("quote {}", encode_hex(quote.id().as_bytes()));
            Ok(())
        }
        "list-quotes" => {
            let filter = Filter {
                kinds: vec![KIND_QUOTE],
                limit: 100,
                offer_ref: args.get(1).cloned(),
                recipient: None,
                satbraid_only: true,
            };
            let discovery = collect_recording(config, book, &filter);
            report_query(&discovery.relays)?;
            for event in &discovery.events {
                match quote_from_event(event) {
                    Ok(quote) => println!(
                        "{} | offer={} | party={} | {}msat",
                        encode_hex(quote.id().as_bytes()),
                        encode_hex(quote.offer().as_bytes()),
                        encode_hex(quote.quoting_party().as_bytes()),
                        quote.amount().to_u64()
                    ),
                    Err(err) => eprintln!("skipping an event: {err}"),
                }
            }
            Ok(())
        }
        "discover" => {
            println!("{} relay(s) known", book.entries().len());
            Ok(())
        }
        "relays" => {
            println!(
                "{:<40} {:<12} {:>5} {:>8} {:>8}",
                "url", "source", "fail", "publish", "query"
            );
            for entry in book.entries() {
                println!(
                    "{:<40} {:<12} {:>5} {:>8} {:>8}",
                    entry.url,
                    entry.source.as_str(),
                    entry.health.consecutive_failures,
                    entry.health.publish_success,
                    entry.health.subscription_success
                );
            }
            Ok(())
        }
        "status" => print_status(config, book),
        _ => Err(usage()),
    }
}

/// Prints every named node profile, with the posture and the reasoning behind it.
fn print_profiles() -> Result<(), String> {
    println!("Node profiles — set {ENV_NODE_PROFILE} to one of these names.");
    println!("Unset means no profile: the bare defaults, exactly as before profiles existed.");
    println!("Your own environment always wins over a profile, variable by variable.\n");
    for profile in NODE_PROFILES {
        println!("{}", profile.name);
        println!("  {}", profile.summary);
        println!("  why: {}", profile.rationale);
        if profile.requires_operator_relays {
            println!("  note: refuses to start unless you set SATBRAID_NOSTR_RELAYS yourself.");
        }
        if profile.uses_public_bootstrap {
            println!(
                "  note: falls back to the shipped third-party bootstrap relays, which this \
                 project neither runs nor vouches for."
            );
        }
        for (var, value) in profile.settings {
            println!("  {var}={value}");
        }
        println!();
    }
    Ok(())
}

/// Prints what this agent is actually configured to do, after profile and environment resolution.
///
/// Exists because every field here is one an operator can get wrong in a way that is silent:
/// publishing to relays they did not mean to, with discovery on when they wanted a closed set, or
/// with a publish threshold they never chose. Printing the value in force — not the value they
/// wrote — is the only version of this that is worth having.
fn print_status(config: &Config, book: &RelayBook) -> Result<(), String> {
    let env = NodeEnv::from_env().map_err(|err| err.to_string())?;
    match env.profile() {
        Some(profile) => {
            println!("profile: {} — {}", profile.name, profile.summary);
            for (var, value) in env.effective_settings() {
                println!("  {var}={value}");
            }
        }
        None => println!("profile: none set (bare defaults)"),
    }
    println!("\nrelays in use ({}):", config.relays().len());
    for relay in config.relays() {
        println!("  {relay}");
    }
    println!("\nrelay discovery (NIP-65): {}", config.relay_discovery());
    println!(
        "relays required per publish: {}",
        config.min_publish_success()
    );
    println!("per-relay timeout: {:?}", config.timeout());
    println!("unroutable relays allowed: {}", config.allow_unroutable());
    match config.relay_store() {
        Some(path) => println!("relay book: {}", path.display()),
        None => println!("relay book: not persisted (relearned from scratch each run)"),
    }
    println!("relays known in the book: {}", active_relays(book).len());
    println!(
        "\nthis agent's public key: {}",
        encode_hex(config.key().public_key())
    );
    println!(
        "\nNote: none of the above is a trust statement. A relay accepting an event has checked \
         that it is well-formed and signed, never that anything it claims is true."
    );
    Ok(())
}

/// Reports what each relay did with a read, and fails if none of them answered.
///
/// An empty result and a total outage look identical in the event list, and they are entirely
/// different situations: one is a market with nothing in it, the other is an agent that is offline
/// and does not know it. Observed for real — a TLS misconfiguration once made every relay fail
/// while the command still exited zero with no output.
fn report_query(relays: &std::collections::BTreeMap<String, QueryOutcome>) -> Result<(), String> {
    let mut answered = 0usize;
    for (relay, outcome) in relays {
        match outcome {
            QueryOutcome::Answered { events, latency_ms } => {
                answered = answered.saturating_add(1);
                eprintln!("{relay}: answered with {events} event(s) in {latency_ms}ms");
            }
            QueryOutcome::Unreachable(reason) => eprintln!("{relay}: unreachable ({reason})"),
        }
    }
    if answered == 0 {
        return Err("no relay answered — this is an outage, not an empty marketplace".to_owned());
    }
    Ok(())
}

fn report(outcomes: &std::collections::BTreeMap<String, PublishOutcome>) {
    // Printed per relay rather than summarised: which relays took an event and which refused it is
    // the only signal a publisher has about censorship, and a summary would discard it.
    for (relay, outcome) in outcomes {
        match outcome {
            PublishOutcome::Accepted => eprintln!("{relay}: accepted"),
            PublishOutcome::Rejected(reason) => eprintln!("{relay}: rejected ({reason})"),
            PublishOutcome::Unreachable(reason) => eprintln!("{relay}: unreachable ({reason})"),
        }
    }
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".to_owned())
}

fn usage() -> String {
    concat!(
        "usage:\n",
        "  satbraid-nostr keygen <file>\n",
        "  satbraid-nostr publish-offer <party-hex> <description> <price-msat>\n",
        "  satbraid-nostr withdraw-offer <offer-id-hex>\n",
        "  satbraid-nostr list-offers\n",
        "  satbraid-nostr quote <offer-id-hex> <party-hex> <amount-msat>\n",
        "  satbraid-nostr list-quotes [offer-id-hex]\n",
        "  satbraid-nostr discover\n",
        "  satbraid-nostr relays\n",
        "  satbraid-nostr profiles\n",
        "  satbraid-nostr status\n",
        "\n",
        "environment: SATBRAID_NOSTR_RELAYS (comma-separated),\n",
        "             SATBRAID_NOSTR_SECRET_FILE (from keygen) or SATBRAID_NOSTR_SECRET (64 hex),\n",
        "             SATBRAID_NOSTR_PROFILE (a named posture; see `satbraid-nostr profiles`)"
    )
    .to_owned()
}
