//! The shipped binary, driven as an operator would: local provisioning end to
//! end, then the stdout / stderr / exit-code contract that scripts pipe on.

use std::{
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    time::{Duration, Instant},
};

const PROXY_VARS: [&str; 4] = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];

fn command(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sovra-cli"));
    cmd.env_remove("SOVRA_API_URL").args(args);
    for name in PROXY_VARS {
        cmd.env_remove(name);
    }
    cmd
}

fn cli(args: &[&str]) -> Output {
    command(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn enrollment_keeps_each_key_on_its_own_machine() {
    let (ca, node) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dir = |d: &Path| d.display().to_string();
    let (ca_dir, node_dir) = (dir(ca.path()), dir(node.path()));

    assert!(cli(&["certs", "ca", "--dir", &ca_dir]).status.success());
    let csr = [
        "certs",
        "csr",
        "--dir",
        &node_dir,
        "--stem",
        "cosigner1",
        "--san",
        "100.64.0.7",
    ];
    assert!(cli(&csr).status.success());

    // Only the CSR travels.
    let travelled = ca.path().join("cosigner1.csr.pem");
    std::fs::copy(node.path().join("cosigner1.csr.pem"), &travelled).unwrap();
    let signed = cli(&["certs", "sign", &dir(&travelled), "--dir", &ca_dir]);
    assert!(signed.status.success(), "{}", text(&signed.stderr));
    // The operator sees what they are signing, default CN and extra SAN included.
    let shown = text(&signed.stdout);
    assert!(
        shown.contains("sovra-cosigner1") && shown.contains("100.64.0.7"),
        "{shown}"
    );
    let cert = std::fs::read_to_string(ca.path().join("cosigner1.cert.pem")).unwrap();
    assert!(cert.contains("BEGIN CERTIFICATE"));
    assert!(!ca.path().join("cosigner1.key.pem").exists());
    assert!(!node.path().join("ca.key.pem").exists());

    let missing = cli(&["certs", "sign", "/no/such.csr.pem", "--dir", &ca_dir]);
    assert!(!missing.status.success());
    assert!(text(&missing.stderr).contains("/no/such.csr.pem"));
}

#[test]
fn identity_is_stable_and_never_regenerated_over_a_damaged_file() {
    let dir = tempfile::tempdir().unwrap();
    let args = ["identity", "--data-dir", dir.path().to_str().unwrap()];
    let first = cli(&args);
    assert!(first.status.success());
    assert_eq!(text(&first.stdout).trim().len(), 64);
    assert_eq!(first.stdout, cli(&args).stdout);

    std::fs::write(dir.path().join("identity.key"), b"short").unwrap();
    let damaged = cli(&args);
    assert!(!damaged.status.success());
    assert!(damaged.stdout.is_empty());
    assert!(text(&damaged.stderr).contains("refusing to regenerate"));
}

/// Answer one HTTP request with `status` and `body`; yields the request text.
/// Every wait is bounded, so a CLI that never calls fails the test instead of
/// hanging it.
fn serve_once(
    status: &'static str,
    body: &'static str,
) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        const PATIENCE: Duration = Duration::from_secs(20);
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + PATIENCE;
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "the CLI never connected");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut request = String::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "the CLI hung up mid-request: {request:?}");
            request.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
            let Some((head, sent)) = request.split_once("\r\n\r\n") else {
                continue;
            };
            let length = head
                .lines()
                .filter_map(|l| l.split_once(": "))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, v)| v.parse().unwrap());
            if sent.len() >= length {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        request
    });
    (url, server)
}

#[test]
fn responses_go_to_stdout_and_failures_to_stderr_with_exit_1() {
    let (url, server) = serve_once("202 Accepted", r#"{"status":"pending"}"#);
    let out = cli(&["--api-url", &url, "broadcast", "--tx", "0x02ab"]);
    let request = server.join().unwrap();
    assert!(request.starts_with("POST /v1/broadcast "), "{request}");
    assert!(
        request.ends_with(r#"{"signed_transaction":"0x02ab"}"#),
        "{request}"
    );
    assert!(out.status.success(), "202 is not a failure");
    assert!(text(&out.stdout).contains("\"pending\""));

    let (url, server) = serve_once("409 Conflict", "plain text");
    let out = cli(&["--api-url", &url, "dkg"]);
    assert!(server.join().unwrap().starts_with("POST /v1/dkg "));
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "a pipe must not receive an error");
    let shown = text(&out.stderr);
    assert!(
        shown.contains("409") && shown.contains("plain text"),
        "{shown}"
    );

    let out = cli(&["--api-url", "http://127.0.0.1:9", "sign", "--tx", "0x02"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("request failed"));
}

/// The API is plaintext because it never leaves the machine; a proxy set for
/// other traffic must not get to see, or answer, a signing request.
#[test]
fn a_loopback_api_is_never_reached_through_a_proxy() {
    let (url, server) = serve_once("200 OK", "{}");
    let mut cmd = command(&["--api-url", &url, "sign", "--tx", "0x02"]);
    for name in PROXY_VARS {
        cmd.env(name, "http://127.0.0.1:9");
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(server.join().unwrap().starts_with("POST /v1/sign "));
}

#[test]
fn malformed_arguments_die_before_any_request() {
    let to = "0x1111111111111111111111111111111111111111";
    for args in [
        ["prepare", "--to", "0x1234", "--value", "1"],
        ["prepare", "--to", to, "--value", "one"],
    ] {
        assert_eq!(cli(&args).status.code(), Some(2), "{args:?}");
    }
}
