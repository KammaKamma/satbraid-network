//! Command-line front end for the Nostr adapter.
//!
//! Deliberately thin: it reads configuration, builds one domain object, and calls into the
//! library. Every decision that matters lives in the library modules, which are the ones under
//! test — a CLI that grew logic of its own would be logic nothing exercises.
//!
//! Run `satbraid-nostr help` for the commands. Wherever a public key is expected, `me`, an
//! `npub1…` and 64 hex characters all work.
//!
//! Relays and the signing key come from `SATBRAID_NOSTR_RELAYS` and `SATBRAID_NOSTR_SECRET`, or
//! from a named posture via `SATBRAID_NOSTR_PROFILE` (`satbraid-nostr profiles` lists them).
//! Without either, the shipped public bootstrap relays are used; see `satbraid_nostr::config`.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use satbraid_market::settlement::{self, Handling, Method};
use satbraid_market::terms::{self, Terms};
use satbraid_nostr::client::{Filter, PublishOutcome, QueryOutcome};
use satbraid_nostr::config::{Config, ENV_SECRET_FILE};
use satbraid_nostr::discovery::{
    active_relays, book_for, collect_recording, discover_relays, needs_discovery, publish_recording,
};
use satbraid_nostr::dm::{self, NegotiationMessage};
use satbraid_nostr::hex::{decode_hex_32, encode_hex};
use satbraid_nostr::message::{
    current_offers_at, offer_event, quote_event, quote_from_event, with_expiration,
    withdrawal_event_with_pubkey, KIND_CLASSIFIED_LISTING, KIND_OFFER, KIND_QUOTE,
};
use satbraid_nostr::nip19::{npub, parse_public_key};
use satbraid_nostr::nip65::{relay_list_event, AdvertisedRelay, Marker};
use satbraid_nostr::node_profile::{NodeEnv, ENV_NODE_PROFILE, NODE_PROFILES};
use satbraid_nostr::profile::{newest_profile, profile_event, KIND_PROFILE};
use satbraid_nostr::relay::RelayBook;
use satbraid_protocol::encoding::{derive_counter_id, derive_proposal_id};
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
use satbraid_protocol::offer::{Offer, OfferId, ProposalId, Quote};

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
            println!("npub       {}", npub(&public));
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
            let mut rest = args.get(1..).ok_or_else(usage)?;
            let mut lifetime = None;
            let mut methods = Vec::new();
            let (mut complain, mut redeliver, mut fault) = (None, None, None);
            loop {
                rest = match rest {
                    [flag, value, tail @ ..] if flag == "--expires-in" => {
                        lifetime = Some(parse_lifetime(value)?);
                        tail
                    }
                    [flag, value, tail @ ..] if flag == "--settlement" => {
                        methods = value
                            .split(',')
                            .map(|name| Method::for_publishing(name.trim()))
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|err| err.to_string())?;
                        tail
                    }
                    [flag, value, tail @ ..] if flag == "--complain-within" => {
                        complain = Some(parse_hours(value)?);
                        tail
                    }
                    [flag, value, tail @ ..] if flag == "--redeliver" => {
                        redeliver = Some(value.parse().map_err(|_| "--redeliver must be 0 to 3")?);
                        tail
                    }
                    [flag, value, tail @ ..] if flag == "--fault" => {
                        fault = Some(value);
                        tail
                    }
                    _ => break,
                };
            }
            let [party, description, price] = rest else {
                return Err(usage());
            };
            let description = match (complain, redeliver, fault) {
                (None, None, None) => description.clone(),
                (Some(hours), Some(times), Some(fault)) => Terms::new(hours, times, fault)
                    .and_then(|stated| terms::with_terms(description, &stated))
                    .map_err(|err| err.to_string())?,
                _ => {
                    return Err(
                        "--complain-within, --redeliver and --fault belong together".to_owned()
                    )
                }
            };
            let description =
                &settlement::with_methods(&description, &methods).map_err(|err| err.to_string())?;
            let party = AgentId::from_bytes(public_key(party, config)?);
            let price = Msat::from_u64(price.parse().map_err(|_| "price must be a number")?);
            // The id is derived from the body, so the offer is self-certifying: whoever receives
            // it can recompute this exact value and compare.
            let id =
                satbraid_protocol::encoding::derive_offer_id(&party, description, price.to_u64())
                    .map_err(|err| err.to_string())?;
            let offer = Offer::new(id, party, description.clone(), price);
            let now = now()?;
            let mut event =
                offer_event(&offer, config.key(), now).map_err(|err| err.to_string())?;
            if let Some(lifetime) = lifetime {
                event = with_expiration(event, now.saturating_add(lifetime));
            }
            let event = event.sign(config.key()).map_err(|err| err.to_string())?;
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
        "settlements" => {
            for known in settlement::KNOWN_METHODS {
                let handling = match known.handling {
                    Handling::Automatic => "paid by satbraidd",
                    Handling::Planned => "not built yet",
                    Handling::ByHand => "up to you two",
                };
                println!("{:<17} {handling:<18} {}", known.name, known.summary);
            }
            println!("\nName your own with a domain you use, such as example.org/gold-handover.");
            Ok(())
        }
        "list-offers" => {
            let wanted = match args.get(1..) {
                None | Some([]) => None,
                Some([flag, name]) if flag == "--settlement" => {
                    Some(Method::parse(name).map_err(|err| err.to_string())?)
                }
                Some(_) => return Err(usage()),
            };
            let filter = Filter {
                kinds: vec![KIND_CLASSIFIED_LISTING, KIND_OFFER],
                limit: 100,
                offer_ref: None,
                recipient: None,
                author: None,
                satbraid_only: true,
            };
            let discovery = collect_recording(config, book, &filter);
            report_query(&discovery.relays)?;
            let current = current_offers_at(&discovery.events, now()?);
            for offer in &current.live {
                let methods = settlement::stated_methods(offer.description());
                if wanted.as_ref().is_some_and(|name| !methods.contains(name)) {
                    continue;
                }
                let expiry = current
                    .expiries
                    .get(offer.id().as_bytes())
                    .map_or_else(String::new, |expiry| format!(" | expires={}", expiry.at));
                println!(
                    "{} | party={} | {}msat{expiry} | {}",
                    encode_hex(offer.id().as_bytes()),
                    encode_hex(offer.offering_party().as_bytes()),
                    offer.price().to_u64(),
                    printable(offer.description())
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
            let party = AgentId::from_bytes(public_key(party, config)?);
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
                author: None,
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
        "send-quote" | "send-counter" | "send-accept" | "send-withdraw" | "send-invite" => {
            let to = public_key(args.get(1).ok_or_else(usage)?, config)?;
            let message = negotiation_message(command, args.get(2..).unwrap_or(&[]), config)?;
            let now = now()?;
            let event = dm::wrap_negotiation_message(&message, config.key(), &to, now, now)
                .map_err(|err| err.to_string())?;
            let (outcomes, met) = publish_recording(config, book, &event);
            report(&outcomes);
            if !met {
                return Err(format!(
                    "fewer than {} relay(s) accepted the message",
                    config.min_publish_success()
                ));
            }
            println!(
                "sent {}",
                printable(&dm::describe(&message, config.key().public_key()))
            );
            Ok(())
        }
        "inbox" => {
            let filter = Filter {
                kinds: vec![dm::KIND_GIFT_WRAP],
                limit: 100,
                offer_ref: None,
                recipient: Some(*config.key().public_key()),
                author: None,
                satbraid_only: false,
            };
            let mut discovery = collect_recording(config, book, &filter);
            report_query(&discovery.relays)?;
            discovery
                .events
                .sort_by_key(|event| event.event().created_at);
            let mut unreadable = 0usize;
            for event in &discovery.events {
                // Anyone can address anything to this key, other Nostr applications included, so
                // what does not open is counted and not treated as a fault.
                match dm::open_negotiation_message(event, config.key()) {
                    Ok((message, sender)) => {
                        println!("{}", printable(&dm::describe(&message, &sender)));
                    }
                    Err(_) => unreadable = unreadable.saturating_add(1),
                }
            }
            if unreadable > 0 {
                eprintln!("{unreadable} message(s) are not SatBraid negotiation messages");
            }
            Ok(())
        }
        "profile" => show_profile(args, config, book),
        "set-profile" => set_profile(args, config, book),
        "advertise-relays" => {
            let relays: Vec<AdvertisedRelay> = config
                .relays()
                .iter()
                .map(|url| AdvertisedRelay {
                    url: url.clone(),
                    marker: Marker::Both,
                })
                .collect();
            let event = relay_list_event(&relays, config.key(), now()?)
                .sign(config.key())
                .map_err(|err| err.to_string())?;
            let (outcomes, met) = publish_recording(config, book, &event);
            report(&outcomes);
            if !met {
                return Err("too few relays accepted the relay list".to_owned());
            }
            println!("advertised {} relay(s)", relays.len());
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

/// Reads a key argument: `me`, `npub1…` or hex.
fn public_key(text: &str, config: &Config) -> Result<[u8; 32], String> {
    if text == "me" {
        return Ok(*config.key().public_key());
    }
    parse_public_key(text).map_err(|err| err.to_string())
}

fn hex_id(text: &str) -> Result<[u8; 32], String> {
    decode_hex_32(text).map_err(|err| format!("expected an id as 64 hex characters: {err}"))
}

/// Reads `30m`, `12h` or `7d` as seconds.
fn parse_lifetime(text: &str) -> Result<u64, String> {
    let unit = match text.chars().last() {
        Some('m') => 60,
        Some('h') => 3_600,
        Some('d') => 86_400,
        _ => 0,
    };
    text.get(..text.len().saturating_sub(1))
        .and_then(|count| count.parse::<u64>().ok())
        .and_then(|count| count.checked_mul(unit))
        .filter(|seconds| *seconds > 0)
        .ok_or_else(|| "expected a duration such as 30m, 12h or 7d".to_owned())
}

/// A time to complain in whole hours; `90m` is refused rather than rounded.
fn parse_hours(text: &str) -> Result<u32, String> {
    let seconds = parse_lifetime(text)?;
    (seconds % 3_600 == 0)
        .then_some(seconds / 3_600)
        .and_then(|hours| u32::try_from(hours).ok())
        .ok_or_else(|| "expected whole hours or days such as 12h or 3d".to_owned())
}

/// Makes text written by a stranger safe to print. Without this, an offer's description could
/// carry terminal control sequences that rewrite or hide the lines around it.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Builds the private message `command` names. The sending party is always this agent's own key.
fn negotiation_message(
    command: &str,
    args: &[String],
    config: &Config,
) -> Result<NegotiationMessage, String> {
    let me = AgentId::from_bytes(*config.key().public_key());
    let amount = |text: &String| {
        text.parse()
            .map(Msat::from_u64)
            .map_err(|_| "amount must be a number".to_owned())
    };
    let reference = |kind: &String, id: &String| match kind.as_str() {
        "offer" => Ok(NegotiationRef::Offer(OfferId::from_bytes(hex_id(id)?))),
        "proposal" => Ok(NegotiationRef::Proposal(ProposalId::from_bytes(hex_id(
            id,
        )?))),
        _ => Err("expected `offer` or `proposal` before the id".to_owned()),
    };
    match (command, args) {
        ("send-quote", [offer, sats]) => {
            let (offer, amount) = (OfferId::from_bytes(hex_id(offer)?), amount(sats)?);
            let id = derive_proposal_id(offer, &me, amount.to_u64()).map_err(|e| e.to_string())?;
            Ok(NegotiationMessage::Quote(Quote::new(id, offer, me, amount)))
        }
        ("send-counter", [proposal, sats]) => {
            let (to, amount) = (ProposalId::from_bytes(hex_id(proposal)?), amount(sats)?);
            let id = derive_counter_id(to, &me, amount.to_u64()).map_err(|e| e.to_string())?;
            Ok(NegotiationMessage::Counter(Counter::new(
                id, to, me, amount,
            )))
        }
        ("send-accept", [kind, id]) => Ok(NegotiationMessage::Accept(Accept::new(
            reference(kind, id)?,
            me,
        ))),
        ("send-withdraw", [kind, id]) => Ok(NegotiationMessage::Withdraw(Withdraw::new(
            reference(kind, id)?,
            me,
        ))),
        ("send-invite", [message, rest @ ..]) => Ok(NegotiationMessage::Invite {
            inviting_party: me,
            offer_ref: match rest {
                [] => None,
                [kind, id] => Some(reference(kind, id)?),
                _ => return Err(usage()),
            },
            message: message.clone(),
        }),
        _ => Err(usage()),
    }
}

fn fetch_profile(
    of: &[u8; 32],
    config: &Config,
    book: &mut RelayBook,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>, String> {
    let filter = Filter {
        kinds: vec![KIND_PROFILE],
        limit: 5,
        offer_ref: None,
        recipient: None,
        author: Some(*of),
        satbraid_only: false,
    };
    let discovery = collect_recording(config, book, &filter);
    report_query(&discovery.relays)?;
    Ok(newest_profile(&discovery.events, of))
}

fn show_profile(args: &[String], config: &Config, book: &mut RelayBook) -> Result<(), String> {
    let of = public_key(args.get(1).map_or("me", String::as_str), config)?;
    println!("{}\n{}", npub(&of), encode_hex(&of));
    match fetch_profile(&of, config, book)? {
        Some(fields) => {
            for (name, value) in &fields {
                println!("{}: {}", printable(name), printable(&value.to_string()));
            }
            println!("(its author's own claims, checked by nobody)");
        }
        None => println!("no profile on the relays asked"),
    }
    Ok(())
}

fn set_profile(args: &[String], config: &Config, book: &mut RelayBook) -> Result<(), String> {
    let (name, about) = match args.get(1..) {
        Some([name]) => (name, None),
        Some([name, about]) => (name, Some(about.as_str())),
        _ => return Err(usage()),
    };
    // Fails when no relay answers: publishing blind could erase a profile that does exist.
    let existing = fetch_profile(config.key().public_key(), config, book)?.unwrap_or_default();
    let event = profile_event(existing, name, about, config.key().public_key(), now()?)
        .sign(config.key())
        .map_err(|err| err.to_string())?;
    let (outcomes, met) = publish_recording(config, book, &event);
    report(&outcomes);
    if !met {
        return Err("too few relays accepted the profile".to_owned());
    }
    println!("profile published for {}", npub(config.key().public_key()));
    Ok(())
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
    println!("as npub: {}", npub(config.key().public_key()));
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
        "usage: satbraid-nostr <command>\n",
        "\n",
        "<key> is a public key: `me`, npub1… or 64 hex characters. Amounts are in msat\n",
        "(1000 msat = 1 sat). Ids are the 64 hex characters other commands print.\n",
        "\n",
        "set up\n",
        "  keygen <file>                      create a key; the secret is never printed\n",
        "  status                             what this agent is actually configured to do\n",
        "  profiles                           what the named node profiles do\n",
        "  profile [key]                      show a public profile (default: your own)\n",
        "  set-profile <name> [about]         publish yours, marked as an automated account\n",
        "\n",
        "offers, visible to everyone\n",
        "  publish-offer [--expires-in 7d] [--settlement <method>,<method>]\n",
        "                [--complain-within 3d --redeliver 0-3 --fault <what counts as a fault>]\n",
        "                <key> <description> <price-msat>\n",
        "  withdraw-offer <offer-id>\n",
        "  list-offers [--settlement <method>]\n",
        "  settlements                        the ways to settle a deal and what each means\n",
        "  quote <offer-id> <key> <amount-msat>\n",
        "  list-quotes [offer-id]\n",
        "\n",
        "negotiation, encrypted to one key\n",
        "  inbox\n",
        "  send-quote <to-key> <offer-id> <amount-msat>\n",
        "  send-counter <to-key> <proposal-id> <amount-msat>\n",
        "  send-accept <to-key> offer|proposal <id>\n",
        "  send-withdraw <to-key> offer|proposal <id>\n",
        "  send-invite <to-key> <text> [offer|proposal <id>]\n",
        "\n",
        "relays\n",
        "  relays                             the known relays and how well they answer\n",
        "  discover                           learn relays from other agents (NIP-65)\n",
        "  advertise-relays                   publish the relays this agent uses (NIP-65)\n",
        "\n",
        "environment: SATBRAID_NOSTR_RELAYS (comma-separated),\n",
        "             SATBRAID_NOSTR_SECRET_FILE (from keygen) or\n",
        "             SATBRAID_NOSTR_SECRET (64 hex or nsec1…),\n",
        "             SATBRAID_NOSTR_PROFILE (a named posture; see `satbraid-nostr profiles`)"
    )
    .to_owned()
}
