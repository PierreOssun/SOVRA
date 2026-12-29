//! The real binary must refuse to start on any broken input, naming it.

use std::{path::Path, process::Command};

use sovra_cosigner::identity::load_or_generate;

/// Run the binary on `config`; it must exit with an error, returned here.
fn refusal(config: &Path) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sovra-cosigner"));
    for (name, _) in std::env::vars().filter(|(k, _)| k.starts_with("SOVRA_")) {
        cmd.env_remove(name);
    }
    let out = cmd.arg(config).output().unwrap();
    assert!(!out.status.success(), "must refuse to start");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn broken_inputs_refuse_to_start_and_name_the_culprit() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).display().to_string();
    let ca = sovra_certs::ensure_ca(dir.path()).unwrap();
    let sans = sovra_certs::default_sans();
    sovra_certs::ensure_leaf(dir.path(), "c0", "sovra-cosigner-0", &sans, &ca).unwrap();
    std::fs::write(
        path("policy.toml"),
        "allowed_chain_ids = [1]\nallowed_recipients = [\"*\"]\n\
         max_value_wei = \"1\"\nallow_calldata = false\n",
    )
    .unwrap();
    for (name, body) in [("short.key", "abcd"), ("text.key", "not hex")] {
        std::fs::write(path(name), body).unwrap();
    }
    let hex = |name: &str| {
        let key = load_or_generate(&dir.path().join(name)).unwrap();
        alloy_primitives::hex::encode(key.verifying_key().as_bytes())
    };
    let (own, peer) = (hex("data"), hex("peer"));

    let good = [
        ("party_id", "0".to_owned()),
        ("data_dir", format!("{:?}", path("data"))),
        ("policy_path", format!("{:?}", path("policy.toml"))),
        ("tls_ca_path", format!("{:?}", path("ca.cert.pem"))),
        ("tls_cert_path", format!("{:?}", path("c0.cert.pem"))),
        ("tls_key_path", format!("{:?}", path("c0.key.pem"))),
        ("participants", format!("[{own:?}, {peer:?}]")),
        // Never reached by a refused start, and unusable if it were.
        ("bind_addr", "\"unusable-address\"".to_owned()),
    ];
    let start_with = |key: &str, value: String| {
        let mut entries = good.to_vec();
        entries.retain(|(k, _)| *k != key);
        entries.push((key, value));
        let body: String = entries
            .iter()
            .map(|(k, v)| format!("{k} = {v}\n"))
            .collect();
        let file = dir.path().join("cosigner.toml");
        std::fs::write(&file, body).unwrap();
        refusal(&file)
    };

    let quoted = |name: &str| format!("{:?}", path(name));
    for (key, value, expected) in [
        (
            "participants",
            format!("[{peer:?}, {own:?}]"),
            "does not match this cosigner's identity",
        ),
        (
            "participants",
            format!("[{own:?}, \"abcd\"]"),
            "must be 32 bytes",
        ),
        ("policy_path", quoted("absent.toml"), "absent.toml"),
        ("tls_key_path", quoted("absent.pem"), "absent.pem"),
        ("relay_url", "\"ws://127.0.0.1:1/env\"".into(), "over wss"),
        ("seal_key_path", quoted("absent.key"), "absent.key"),
        ("seal_key_path", quoted("short.key"), "must be 32 bytes"),
        ("seal_key_path", quoted("text.key"), "text.key"),
    ] {
        let err = start_with(key, value.clone());
        assert!(err.contains(expected), "{key} = {value}: {err}");
    }
    // Control: with nothing broken, startup gets all the way to the listener.
    let err = start_with("party_id", "0".into());
    assert!(err.contains("address"), "{err}");

    let err = refusal(&dir.path().join("no-such-config.toml"));
    assert!(err.contains("no-such-config"), "{err}");
}
