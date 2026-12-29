//! [`RemoteBackend`] against scripted cosigners: which party is asked, in what
//! order answers are weighed, and what stops a ceremony before it starts. No
//! MPC runs here. The scripts return answers an honest cosigner never would.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use alloy_primitives::B256;
use axum::{
    Json, Router,
    body::Bytes,
    http::{HeaderMap, StatusCode, Uri},
};
use serde_json::{Value, json};
use sovra_ipc::{
    control::{CORRELATION_HEADER, CORRELATION_ID},
    remote::{RemoteBackend, fetch_signer},
    tls::{TlsMaterials, serve_mtls},
};
use sovra_mpc::{MpcBackend, MpcError};
use sovra_types::NetworkId;
use url::Url;

const KEY_A: &str = "0x020101010101010101010101010101010101010101010101010101010101010101";
const KEY_B: &str = "0x030202020202020202020202020202020202020202020202020202020202020202";

struct Hit {
    path: String,
    correlation: Option<String>,
    body: Value,
}

/// A cosigner that answers each path with a fixed status and body.
struct Fake {
    url: Url,
    hits: Arc<Mutex<Vec<Hit>>>,
}

impl Fake {
    fn asked(&self, path: &str) -> bool {
        self.hits.lock().unwrap().iter().any(|h| h.path == path)
    }
}

fn materials(dir: &std::path::Path) -> Arc<TlsMaterials> {
    let ca = sovra_certs::ensure_ca(dir).unwrap();
    let sans = sovra_certs::default_sans();
    let leaf = sovra_certs::ensure_leaf(dir, "party", "sovra-party", &sans, &ca).unwrap();
    Arc::new(
        TlsMaterials::load(dir.join(sovra_certs::CA_CERT_FILE), &leaf.cert, &leaf.key).unwrap(),
    )
}

fn fake(tls: &Arc<TlsMaterials>, script: &[(&str, u16, Value)]) -> Fake {
    let script: HashMap<String, (StatusCode, Value)> = script
        .iter()
        .map(|(path, status, body)| {
            let status = StatusCode::from_u16(*status).unwrap();
            (format!("/{path}"), (status, body.clone()))
        })
        .collect();
    let script = Arc::new(script);
    let hits = Arc::new(Mutex::new(Vec::new()));
    let log = hits.clone();
    let router = Router::new().fallback(move |uri: Uri, headers: HeaderMap, body: Bytes| {
        let (script, log) = (script.clone(), log.clone());
        async move {
            log.lock().unwrap().push(Hit {
                path: uri.path().trim_start_matches('/').to_owned(),
                correlation: headers
                    .get(CORRELATION_HEADER)
                    .map(|v| v.to_str().unwrap().to_owned()),
                body: serde_json::from_slice(&body).unwrap_or(Value::Null),
            });
            let missing = (StatusCode::NOT_FOUND, Value::Null);
            let (status, body) = script.get(uri.path()).cloned().unwrap_or(missing);
            (status, Json(body))
        }
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let tls = tls.clone();
    tokio::spawn(async move { serve_mtls(listener, router, &tls).await.unwrap() });
    Fake {
        url: url.parse().unwrap(),
        hits,
    }
}

fn roster(threshold: u8, hash: u8, version: u8) -> Value {
    json!({
        "n": 2,
        "threshold": threshold,
        "roster_hash": B256::repeat_byte(hash),
        "ceremony_version": version,
    })
}

fn public_key(key: &str) -> Value {
    json!({ "public_key": key })
}

fn signature(r: &str) -> Value {
    json!({ "signatures": [{ "r": r, "s": "0x2", "y_parity": false }] })
}

fn backend(tls: &TlsMaterials, parties: &[(u8, &Fake)], threshold: usize) -> RemoteBackend {
    let urls = parties.iter().map(|(id, f)| (*id, f.url.clone())).collect();
    RemoteBackend::new(urls, threshold, tls).unwrap()
}

#[tokio::test]
async fn a_misconfigured_cosigner_set_is_refused_at_construction() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let set = |urls: &[(u8, &str)]| -> Vec<(u8, Url)> {
        urls.iter().map(|(i, u)| (*i, u.parse().unwrap())).collect()
    };
    let good = [(0, "https://a/"), (1, "https://b/")];
    for (urls, threshold, expected) in [
        (set(&[(0, "https://a/"), (1, "http://b/")]), 2, "plaintext"),
        (set(&[(0, "https://a/"), (0, "https://b/")]), 2, "duplicate"),
        (set(&good), 1, "threshold 1"),
        (set(&good), 3, "threshold 3"),
        (vec![], 2, "threshold 2"),
    ] {
        let err = RemoteBackend::new(urls, threshold, &tls)
            .err()
            .expect("must be refused");
        assert!(err.to_string().contains(expected), "{err}");
    }
    RemoteBackend::new(set(&good), 2, &tls).unwrap();
}

/// Every way two cosigners can disagree is named before `/dkg` reaches anyone.
#[tokio::test]
async fn preflight_stops_a_mismatched_fleet_before_the_ceremony() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let mut unversioned = roster(2, 1, 0);
    unversioned
        .as_object_mut()
        .unwrap()
        .remove("ceremony_version");
    for (other, expected) in [
        (roster(3, 1, 2), "configured 3-of-2"),
        (roster(2, 9, 2), "participant lists diverge"),
        (roster(2, 1, 1), "upgrade every cosigner"),
        (unversioned, "cosigner1 runs 0"),
    ] {
        let ok = ("dkg", 200, public_key(KEY_A));
        let a = fake(&tls, &[("roster", 200, roster(2, 1, 2)), ok.clone()]);
        let b = fake(&tls, &[("roster", 200, other), ok]);
        let err = backend(&tls, &[(0, &a), (1, &b)], 2)
            .dkg()
            .await
            .unwrap_err();
        assert!(matches!(err, MpcError::PartyMismatch(_)), "{err}");
        assert!(err.to_string().contains(expected), "{err}");
        assert!(!a.asked("dkg") && !b.asked("dkg"));
    }
}

#[tokio::test]
async fn dkg_needs_every_party_and_one_answer() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let party = |key| {
        let script = [
            ("roster", 200, roster(2, 1, 2)),
            ("dkg", 200, public_key(key)),
        ];
        fake(&tls, &script)
    };
    let (a, b, liar) = (party(KEY_A), party(KEY_A), party(KEY_B));
    let agreed = backend(&tls, &[(0, &a), (1, &b)], 2).dkg().await.unwrap();
    assert_eq!(agreed.to_string(), KEY_A);

    let err = backend(&tls, &[(0, &a), (1, &liar)], 2)
        .dkg()
        .await
        .unwrap_err();
    assert!(matches!(err, MpcError::PartyMismatch(_)), "{err}");

    let down = fake(&tls, &[("roster", 500, Value::Null)]);
    let err = backend(&tls, &[(0, &a), (1, &down)], 2)
        .dkg()
        .await
        .unwrap_err();
    assert!(err.to_string().contains("must be online"), "{err}");
}

/// Shards that disagree on the wallet key must not be refreshed together.
#[tokio::test]
async fn refresh_refuses_diverging_or_missing_shards() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let party = |status, body| {
        let script = [
            ("roster", 200, roster(2, 1, 2)),
            ("pubkey", status, body),
            ("refresh", 200, public_key(KEY_A)),
        ];
        fake(&tls, &script)
    };
    let a = party(200, public_key(KEY_A));
    for other in [party(200, public_key(KEY_B)), party(404, Value::Null)] {
        assert!(
            backend(&tls, &[(0, &a), (1, &other)], 2)
                .refresh()
                .await
                .is_err()
        );
        assert!(!a.asked("refresh") && !other.asked("refresh"));
    }
    let b = party(200, public_key(KEY_A));
    let refreshed = backend(&tls, &[(0, &a), (1, &b)], 2).refresh().await;
    assert_eq!(refreshed.unwrap().to_string(), KEY_A);
}

#[tokio::test]
async fn sign_asks_the_preferred_ready_parties_in_canonical_order() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let ready = || {
        let script = [
            ("signer", 200, public_key(KEY_A)),
            ("roster", 200, roster(2, 1, 2)),
            ("sign", 200, signature("0x1")),
        ];
        fake(&tls, &script)
    };
    let (p2, p0, p1) = (ready(), ready(), ready());
    let backend = backend(&tls, &[(2, &p2), (0, &p0), (1, &p1)], 2);
    let parts = CORRELATION_ID
        .scope(
            "trace-me".into(),
            backend.sign(NetworkId::Ethereum, &[1, 2]),
        )
        .await
        .unwrap();
    assert_eq!(parts.len(), 1);
    assert!(!p1.asked("sign"), "the last party in preference stays cold");
    for party in [&p2, &p0] {
        let hits = party.hits.lock().unwrap();
        let sign = hits.iter().find(|h| h.path == "sign").unwrap();
        assert_eq!(sign.body["participants"], json!([0, 2]));
        assert_eq!(sign.body["unsigned_transaction"], "0x0102");
        assert_eq!(sign.correlation.as_deref(), Some("trace-me"));
    }
}

/// Messages differ between ceremony versions, so a mixed pair can never sign:
/// a compatible pair is used if there is one, and otherwise nobody is asked.
#[tokio::test]
async fn signers_are_picked_from_one_ceremony_version() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let party = |version| {
        let script = [
            ("signer", 200, public_key(KEY_A)),
            ("roster", 200, roster(2, 1, version)),
            ("sign", 200, signature("0x1")),
        ];
        fake(&tls, &script)
    };
    let (p0, p1, p2) = (party(2), party(1), party(2));
    backend(&tls, &[(0, &p0), (1, &p1), (2, &p2)], 2)
        .sign(NetworkId::Ethereum, &[1])
        .await
        .unwrap();
    assert!(p0.asked("sign") && p2.asked("sign") && !p1.asked("sign"));

    let (p0, p1) = (party(2), party(1));
    let err = backend(&tls, &[(0, &p0), (1, &p1)], 2)
        .sign(NetworkId::Ethereum, &[1])
        .await
        .unwrap_err();
    assert!(matches!(err, MpcError::PartyMismatch(_)), "{err}");
    assert!(
        err.to_string().contains("cosigner0: 2, cosigner1: 1"),
        "{err}"
    );
    assert!(!p0.asked("sign") && !p1.asked("sign"));
}

/// A veto outranks a transport error, names only the parties that vetoed,
/// and never causes the spare party to be asked instead.
#[tokio::test]
async fn a_veto_is_final_and_attributed() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let party = |status, body| {
        let script = [
            ("signer", 200, public_key(KEY_A)),
            ("roster", 200, roster(2, 1, 2)),
            ("sign", status, body),
        ];
        fake(&tls, &script)
    };
    let failing = party(502, json!({ "error": "peer never joined" }));
    let vetoing = party(403, json!({ "reason": "over ceiling" }));
    // A 403 without the agreed shape still counts, with its text as reason.
    let odd = party(403, json!("nope"));
    let spare = party(200, signature("0x1"));

    for (pair, expected) in [
        ([(0, &failing), (1, &vetoing)], vec![(1, "over ceiling")]),
        (
            [(2, &odd), (1, &vetoing)],
            vec![(1, "over ceiling"), (2, "\"nope\"")],
        ),
    ] {
        let parties = [pair[0], pair[1], (3, &spare)];
        let err = backend(&tls, &parties, 2)
            .sign(NetworkId::Ethereum, &[1])
            .await
            .unwrap_err();
        let MpcError::Rejected { vetoes } = err else {
            panic!("expected a veto, got {err}");
        };
        let seen: Vec<_> = vetoes
            .iter()
            .map(|v| (v.party, v.reason.as_str()))
            .collect();
        assert_eq!(seen, expected);
        assert!(!spare.asked("sign"), "a veto must not trigger failover");
    }
}

#[tokio::test]
async fn sign_fails_cleanly_on_too_few_signers_and_bad_answers() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let party = |ready, body| {
        let script = [
            ("signer", ready, Value::Null),
            ("roster", 200, roster(2, 1, 2)),
            ("sign", 200, body),
        ];
        fake(&tls, &script)
    };
    let a = party(200, signature("0x1"));
    for (other, expected) in [
        (party(404, Value::Null), "only 1 of 2 cosigners ready"),
        (party(200, json!({ "surprise": 1 })), "bad response"),
        (party(200, signature("0x9")), "cosigner1 returned"),
    ] {
        let err = backend(&tls, &[(0, &a), (1, &other)], 2)
            .sign(NetworkId::Ethereum, &[1])
            .await
            .unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }
}

/// "No shard" and "could not tell" must never be confused: the first may lead
/// an operator to run a new DKG.
#[tokio::test]
async fn fetch_signer_separates_no_shard_from_failure() {
    let dir = tempfile::tempdir().unwrap();
    let tls = materials(dir.path());
    let http = tls.http_client(Duration::from_secs(5)).unwrap();
    let ask = |status, body| {
        let cosigner = fake(&tls, &[("signer", status, body)]);
        let http = http.clone();
        async move { fetch_signer(&http, &cosigner.url).await }
    };
    assert!(ask(404, Value::Null).await.unwrap().is_none());
    let key = ask(200, public_key(KEY_A)).await.unwrap().unwrap();
    assert_eq!(key.to_string(), KEY_A);
    assert!(ask(500, Value::Null).await.is_err());
    assert!(ask(200, json!({ "public_key": "0x00" })).await.is_err());
}
