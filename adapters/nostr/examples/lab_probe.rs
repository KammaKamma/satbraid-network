//! Local laboratory wire probe. Only explicit ws:// laboratory URLs, never discovery.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]

use satbraid_nostr::{dm, event::UnsignedEvent, hex::encode_hex, keys::TransportKey};
use serde_json::{json, Value};
use std::error::Error;
use std::io::{self, Read};
use std::net::TcpStream;
use std::time::Duration;
use tungstenite::{Message, WebSocket};

type Outcome<T> = Result<T, Box<dyn Error>>;

fn socket(url: &str) -> Outcome<WebSocket<TcpStream>> {
    let parsed = url::Url::parse(url)?;
    let host = parsed.host_str().ok_or("missing host")?;
    if parsed.scheme() != "ws" || !matches!(host, "relay-a" | "relay-b" | "127.0.0.1" | "localhost")
    {
        return Err("probe permits only explicit local lab hosts".into());
    }
    let stream = TcpStream::connect((host, parsed.port().unwrap_or(7447)))?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
    Ok(tungstenite::client(url, stream)?.0)
}

fn next(ws: &mut WebSocket<TcpStream>) -> Outcome<Value> {
    loop {
        if let Message::Text(text) = ws.read()? {
            return Ok(serde_json::from_str(&text)?);
        }
    }
}

fn run(input: Value) -> Outcome<Value> {
    let mode = input["mode"].as_str().ok_or("missing mode")?;
    if matches!(mode, "key" | "sign" | "open") {
        let key = TransportKey::from_hex(input["secret"].as_str().ok_or("missing test secret")?)?;
        if mode == "key" {
            return Ok(json!({"pubkey": encode_hex(key.public_key())}));
        }
        if mode == "open" {
            let event = satbraid_nostr::event::SignedEvent::from_json(&input["event"])?;
            return Ok(json!({"opened": dm::open_negotiation_message(&event, &key).is_ok()}));
        }
        let tags: Vec<Vec<String>> = serde_json::from_value(input["tags"].clone())?;
        let event = UnsignedEvent {
            pubkey: *key.public_key(),
            created_at: input["created_at"].as_u64().ok_or("missing timestamp")?,
            kind: u32::try_from(input["kind"].as_u64().ok_or("missing kind")?)?,
            tags,
            content: input["content"]
                .as_str()
                .ok_or("missing content")?
                .to_owned(),
        }
        .sign(&key)?;
        return Ok(event.to_json());
    }
    let url = input["url"].as_str().ok_or("missing url")?;
    let mut ws = socket(url)?;
    if mode == "live" {
        ws.send(Message::Text(
            json!(["REQ", "live", {"ids": [input["event"]["id"]]}]).to_string(),
        ))?;
        loop {
            if next(&mut ws)?[0] == "EOSE" {
                break;
            }
        }
        let mut publisher = socket(url)?;
        publisher.send(Message::Text(json!(["EVENT", input["event"]]).to_string()))?;
        let ack = next(&mut publisher)?;
        let received = next(&mut ws)?;
        ws.send(Message::Text(json!(["CLOSE", "live"]).to_string()))?;
        // An empty subscription is a round-trip barrier after CLOSE.
        ws.send(Message::Text(
            json!(["REQ", "barrier", {"ids": ["0".repeat(64)]}]).to_string(),
        ))?;
        let barrier = next(&mut ws)?;
        publisher.send(Message::Text(
            json!(["EVENT", input["after_close"]]).to_string(),
        ))?;
        let _ = next(&mut publisher)?;
        let closed = matches!(
            ws.read(),
            Err(tungstenite::Error::Io(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                )
        );
        return Ok(json!({"ack":ack,"received":received,"barrier":barrier,"closed":closed}));
    }
    let raw = input
        .get("raw")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input["message"].to_string());
    ws.send(Message::Text(raw))?;
    let until = input["until"].as_str().unwrap_or("OK");
    let mut replies = Vec::new();
    for _ in 0..4096 {
        let reply = next(&mut ws)?;
        let done = reply[0] == until || reply[0] == "NOTICE";
        replies.push(reply);
        if done {
            return Ok(json!(replies));
        }
    }
    Err("reply limit exceeded".into())
}

fn main() -> Outcome<()> {
    let mut input = String::new();
    io::stdin().take(4_000_000).read_to_string(&mut input)?;
    println!("{}", run(serde_json::from_str(&input)?)?);
    Ok(())
}
