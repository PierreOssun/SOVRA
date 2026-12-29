//! The real orchestrator binary must refuse a broken configuration before it
//! waits for any cosigner, and say which part is broken.

use std::process::Command;

fn refusal(env: &[(&str, &str)]) -> String {
    // An empty working directory: no default config file to fall back on.
    let cwd = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sovra-api"));
    for (name, _) in std::env::vars().filter(|(k, _)| k.starts_with("SOVRA_")) {
        cmd.env_remove(name);
    }
    let out = cmd
        .current_dir(cwd.path())
        .envs(env.iter().copied())
        .output()
        .unwrap();
    assert!(!out.status.success(), "must refuse to start");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn broken_configuration_refuses_to_start_and_names_the_culprit() {
    let dir = tempfile::tempdir().unwrap();
    let ca = sovra_certs::ensure_ca(dir.path()).unwrap();
    let sans = sovra_certs::default_sans();
    sovra_certs::ensure_leaf(dir.path(), "api", "sovra-orchestrator", &sans, &ca).unwrap();
    let path = |name: &str| dir.path().join(name).display().to_string();
    let (ca, cert, key) = (
        path("ca.cert.pem"),
        path("api.cert.pem"),
        path("api.key.pem"),
    );
    let base = [
        ("SOVRA_RPC_URL", "http://127.0.0.1:9"),
        ("SOVRA_RELAY_BIND", "127.0.0.1:0"),
        ("SOVRA_TLS_CA_PATH", ca.as_str()),
        ("SOVRA_TLS_CERT_PATH", cert.as_str()),
        ("SOVRA_TLS_KEY_PATH", key.as_str()),
    ];
    let with = |extra: &[(&str, &str)]| refusal(&[&base[..], extra].concat());

    const URLS: &str = "SOVRA_COSIGNER_URLS";
    let two = "0=https://127.0.0.1:9,1=https://127.0.0.1:9";
    for (extra, expected) in [
        (&[][..], "no cosigners configured"),
        // An unfilled `.env` line counts as unset.
        (&[(URLS, " ")], "no cosigners configured"),
        (&[(URLS, "https://a")], "expected <party_id>=<url>"),
        (&[(URLS, "0=http://a,1=https://b")], "plaintext is refused"),
        (&[(URLS, "0=https://a,0=https://b")], "duplicate party id"),
        (&[(URLS, two), ("SOVRA_THRESHOLD", "3")], "threshold 3"),
        (&[(URLS, two), ("SOVRA_RPC_URL", "nope")], "invalid RPC URL"),
        (
            &[(URLS, two), ("SOVRA_TLS_CA_PATH", "/absent.pem")],
            "/absent.pem",
        ),
    ] {
        let err = with(extra);
        assert!(err.contains(expected), "{extra:?}: {err}");
    }

    assert!(refusal(&[]).contains("rpc_url"));
    // An explicitly named file must exist, unlike the default one.
    let err = refusal(&[("SOVRA_CONFIG", "/no/such/config")]);
    assert!(err.contains("/no/such/config"), "{err}");
}
