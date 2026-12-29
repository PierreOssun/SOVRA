//! Operator CLI: the `sovra-api` orchestrator endpoints plus local
//! provisioning.
//!
//! One subcommand per endpoint — `dkg`, `prepare`, `sign`, `broadcast` —
//! each a thin HTTP call that pretty-prints the JSON response, so the whole
//! vertical slice can be driven from a shell without hand-writing curl
//! bodies. Two local verb families run with no orchestrator at all: `certs`
//! (CA + CSR enrollment — this IS where key material is handled, on the
//! machine it belongs to) and `identity` (a cosigner's roster key, mintable
//! before the cosigner ever starts). Local verbs exist in this shipped
//! binary so a deployed host never needs the Rust toolchain.
//!
//! Composable by design: stdout carries only the response JSON (errors go to
//! stderr, non-2xx exits 1), so `prepare | jq -r .unsigned_transaction` feeds
//! straight into `sign --tx`, and `sign | jq -r .signed_transaction` into
//! `broadcast --tx`. A 202 (submitted, unmined) is a success exit — pending
//! is not a failure.

mod certs;
mod identity;
mod types;

use std::{net::IpAddr, process::ExitCode};

use clap::Parser;
use reqwest::Client;
use serde_json::{Value, json};
use types::*;

/// The API is plaintext because it stays on loopback, but reqwest would send
/// even those requests through a configured `HTTP_PROXY`. A remote API may
/// legitimately sit behind one, so only loopback opts out.
fn client_for(base: &str) -> reqwest::Result<Client> {
    let loopback = reqwest::Url::parse(base).is_ok_and(|url| {
        url.host_str().is_some_and(|host| {
            let ip = host.trim_matches(['[', ']']).parse::<IpAddr>();
            host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback())
        })
    });
    let builder = Client::builder();
    if loopback {
        builder.no_proxy().build()
    } else {
        builder.build()
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let (path, body) = match &cli.command {
        // Local provisioning — no orchestrator involved.
        Command::Certs(cmd) => return certs::run(cmd),
        Command::Identity { data_dir } => return identity::run(data_dir),
        Command::Dkg => ("/v1/dkg", None),
        Command::Prepare { to, value, data } => (
            "/v1/prepare",
            Some(json!({ "to": to, "value": value, "data": data })),
        ),
        Command::Sign { tx } => ("/v1/sign", Some(json!({ "unsigned_transaction": tx }))),
        Command::Broadcast { tx } => ("/v1/broadcast", Some(json!({ "signed_transaction": tx }))),
    };
    // all four are POST, so Method can drop out entirely

    let base = cli.api_url.trim_end_matches('/');
    let client = match client_for(base) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("could not set up the HTTP client: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut req = client.post(format!("{base}{path}"));
    if let Some(body) = &body {
        req = req.json(body);
    }
    let response = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            // reqwest's Display hides the cause; walk the source chain
            let mut msg = err.to_string();
            let mut source = std::error::Error::source(&err);
            while let Some(cause) = source {
                msg.push_str(&format!(": {cause}"));
                source = cause.source();
            }
            eprintln!("request failed: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    // round-trip through Value: valid JSON gets pretty-printed, anything else passes through
    let pretty = serde_json::from_str::<Value>(&text)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or(text);

    if status.is_success() {
        println!("{pretty}");
        ExitCode::SUCCESS
    } else {
        eprintln!("{status}\n{pretty}");
        ExitCode::FAILURE
    }
}
