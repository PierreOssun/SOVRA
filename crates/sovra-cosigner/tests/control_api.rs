//! Every answer a cosigner gives without running MPC. The relay URL is dead
//! on purpose: a handler that dials the hub before finishing its checks shows
//! up here as a 502 instead of the expected status.

use std::{sync::Arc, time::Duration};

use alloy_primitives::{Address, B256, Bytes, U256};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sovra_cosigner::{run::build_router, state::CosignerState};
use sovra_ipc::tls::TlsMaterials;
use sovra_state::SignerStore;
use sovra_types::{ACTIVE_SIGNER_ID, KeyShare, PubkeySec1, SignerId, SignerMetadata};
use tower::ServiceExt;

const KEY: &str = "0x020101010101010101010101010101010101010101010101010101010101010101";

fn key(id: u8) -> SigningKey {
    SigningKey::from_bytes(&[id + 1; 32])
}

/// Party 0 of a 2-of-3 roster, not provisioned.
fn party0(dir: &std::path::Path) -> CosignerState {
    let ca = sovra_certs::ensure_ca(dir).unwrap();
    let sans = sovra_certs::default_sans();
    let leaf = sovra_certs::ensure_leaf(dir, "party", "sovra-party", &sans, &ca).unwrap();
    let tls =
        TlsMaterials::load(dir.join(sovra_certs::CA_CERT_FILE), &leaf.cert, &leaf.key).unwrap();
    CosignerState {
        party_id: 0,
        signing_key: key(0),
        roster: Some((0..3).map(|id| key(id).verifying_key()).collect()),
        threshold: 2,
        store: SignerStore::open(dir.join("store")).unwrap(),
        relay_url: "wss://127.0.0.1:9/env".into(),
        relay_tls: tls.ws_client_config().unwrap(),
        ttl: Duration::from_secs(5),
        op: tokio::sync::Mutex::new(()),
        policy: sovra_policy::Policy {
            allowed_chain_ids: vec![11155111],
            allowed_recipients: sovra_policy::Recipients::Any,
            max_value_wei: U256::MAX,
            max_fee_wei: Some(U256::MAX),
            allow_calldata: false,
            allow_contract_creation: false,
        },
    }
}

async fn send(router: &Router, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    send(router, "GET", path, Value::Null).await
}

fn dkg(n: u8, threshold: u8) -> Value {
    json!({ "instance": B256::ZERO, "n_parties": n, "threshold": threshold })
}

fn refresh(n: u8, threshold: u8) -> Value {
    let mut body = dkg(n, threshold);
    body["public_key"] = json!(KEY);
    body
}

fn sign(participants: &[u8]) -> Value {
    let prepared = sovra_eth::prepare(sovra_eth::TxIntent {
        chain_id: 11155111,
        nonce: 0,
        kind: alloy_primitives::TxKind::Call(Address::repeat_byte(0x11)),
        value: U256::from(1),
        gas_limit: 21_000,
        data: Bytes::new(),
        params: sovra_eth::TxParams::Legacy { gas_price: 3 },
    })
    .unwrap();
    json!({
        "instance": B256::ZERO,
        "network": "ethereum",
        "unsigned_transaction": sovra_eth::encode_unsigned(&prepared.tx),
        "participants": participants,
    })
}

fn provision(state: &CosignerState, shard: &[u8]) {
    let meta = SignerMetadata {
        signer_id: SignerId::new(ACTIVE_SIGNER_ID),
        public_key: KEY.parse::<PubkeySec1>().unwrap(),
    };
    let shard = KeyShare::from(shard.to_vec());
    state.store.save_shard(&meta, &shard).unwrap();
}

#[tokio::test]
async fn an_unprovisioned_party_says_so_on_every_route() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(Arc::new(party0(dir.path())));

    assert_eq!(get(&router, "/health").await.0, StatusCode::OK);
    let (status, body) = get(&router, "/identity").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["verifying_key"],
        alloy_primitives::hex::encode(key(0).verifying_key().as_bytes())
    );
    // 404 is what tells the orchestrator "no shard" rather than "broken".
    assert_eq!(get(&router, "/signer").await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&router, "/pubkey").await.0, StatusCode::NOT_FOUND);
    for (path, body) in [("/sign", sign(&[0, 1])), ("/refresh", refresh(3, 2))] {
        let (status, body) = send(&router, "POST", path, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        assert_eq!(body["error"], "no key shard; run dkg first", "{path}");
    }
}

/// Bootstrap mode: identity is served so the roster can be collected, and
/// everything that needs the roster refuses.
#[tokio::test]
async fn without_a_roster_only_the_identity_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = party0(dir.path());
    state.roster = None;
    let router = build_router(Arc::new(state));

    assert_eq!(get(&router, "/identity").await.0, StatusCode::OK);
    assert_eq!(get(&router, "/roster").await.0, StatusCode::CONFLICT);
    for (path, body) in [
        ("/dkg", dkg(3, 2)),
        ("/sign", sign(&[0, 1])),
        ("/refresh", refresh(3, 2)),
    ] {
        let (status, body) = send(&router, "POST", path, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        assert_eq!(body["error"], "participant roster not configured");
    }
}

#[tokio::test]
async fn malformed_signing_subsets_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(Arc::new(party0(dir.path())));
    for subset in [
        &[][..],
        &[0],       // below the threshold
        &[0, 1, 2], // above it
        &[1, 0],    // not canonical
        &[0, 0],    // duplicate
        &[0, 3],    // outside the roster
        &[1, 2],    // valid, but not ours
    ] {
        let (status, body) = send(&router, "POST", "/sign", sign(subset)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{subset:?}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("invalid signing subset"), "{error}");
    }
}

#[tokio::test]
async fn a_scheme_the_party_is_not_configured_for_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = party0(dir.path());
    let router = build_router(Arc::new(state));
    for (n, t) in [(2, 2), (3, 3), (4, 2)] {
        for (path, body) in [("/dkg", dkg(n, t)), ("/refresh", refresh(n, t))] {
            let (status, body) = send(&router, "POST", path, body).await;
            assert_eq!(status, StatusCode::CONFLICT, "{path} {t}-of-{n}");
            let error = body["error"].as_str().unwrap();
            assert!(error.contains("scheme mismatch"), "{error}");
        }
    }
}

#[tokio::test]
async fn a_busy_party_answers_409_but_still_serves_reads() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(party0(dir.path()));
    let router = build_router(state.clone());
    let _running = state.op.lock().await;
    for (path, body) in [
        ("/dkg", dkg(3, 2)),
        ("/sign", sign(&[0, 1])),
        ("/refresh", refresh(3, 2)),
    ] {
        let (status, body) = send(&router, "POST", path, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        assert_eq!(body["error"], "an mpc run is already in progress");
    }
    assert_eq!(get(&router, "/health").await.0, StatusCode::OK);
    assert_eq!(get(&router, "/roster").await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_unreachable_hub_is_a_502_that_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(Arc::new(party0(dir.path())));
    // Twice: the second would be a 409 if the lock or a shard had leaked.
    for _ in 0..2 {
        let (status, _) = send(&router, "POST", "/dkg", dkg(3, 2)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }
    assert_eq!(get(&router, "/signer").await.0, StatusCode::NOT_FOUND);
}

/// A crash between the metadata write and the shard write must block a new
/// DKG, and the operator detail must stay in the log.
#[tokio::test]
async fn a_half_written_store_is_neither_overwritten_nor_leaked() {
    let dir = tempfile::tempdir().unwrap();
    let state = party0(dir.path());
    provision(&state, b"not a real shard");
    let router = build_router(Arc::new(state));

    // An unreadable shard fails, and must not look like "no shard" (404).
    let (status, _) = get(&router, "/pubkey").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    let shard = dir.path().join("store").join(ACTIVE_SIGNER_ID);
    std::fs::remove_file(shard.join("shard.bin")).unwrap();
    let (status, body) = send(&router, "POST", "/dkg", dkg(3, 2)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("refusing to overwrite")
    );
    let (status, body) = get(&router, "/signer").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "internal storage error");
}

/// The pre-flight only compares hashes, so each thing the parties must agree
/// on has to change it.
#[tokio::test]
async fn the_roster_hash_commits_to_order_size_and_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let info = |edit: fn(&mut CosignerState)| {
        let mut state = party0(dir.path());
        edit(&mut state);
        state.roster_info().unwrap()
    };
    let base = info(|_| {});
    assert_eq!((base.n, base.threshold), (3, 2));
    assert_eq!(
        base,
        info(|s| s.party_id = 1),
        "same roster, any party's view"
    );
    let edits: [fn(&mut CosignerState); 4] = [
        |s| s.threshold = 3,
        |s| s.roster.as_mut().unwrap().swap(0, 1),
        |s| s.roster.as_mut().unwrap()[2] = key(9).verifying_key(),
        |s| s.roster.as_mut().unwrap().truncate(2),
    ];
    for edit in edits {
        assert_ne!(base.roster_hash, info(edit).roster_hash);
    }
}
