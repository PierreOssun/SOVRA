//! Startup recovery: rebuild the in-memory "active public key" from the
//! cosigners' shard stores, since the orchestrator persists nothing itself.
//!
//! Why probe all n and compare: after a crash mid-DKG the stores can disagree
//! (some shards written, some not). Serving with a half-provisioned key would
//! be unsound, so divergent public keys among *reachable* parties refuse
//! startup with an operator-facing remedy instead of guessing. Unreachable
//! parties are tolerated as long as at least `threshold` answer — the cold
//! recovery party is expected to be offline in normal operation — and a
//! reachable party with an EMPTY store is tolerated when a t-quorum of
//! agreeing shards exists: that is a rebuilt host whose shard is lost, and
//! refusing to boot would block degraded signing with the surviving shards.
//! All reachable 404 → fresh install. Pattern: fail-fast startup gate.

use sovra_ipc::remote::fetch_signer;
use sovra_types::PubkeySec1;
use url::Url;

#[derive(thiserror::Error, Debug)]
pub enum RecoverError {
    /// No key has a quorum among the parties that answered. Wiping is safe
    /// only when no offline party can hold the missing shard.
    #[error(
        "no key is held by {threshold} of the reachable cosigners ({}). Do NOT wipe \
         anything yet: bring every cosigner online (an offline party may hold the \
         missing shard) and restart. Only if all are online and this error remains \
         is it partial dkg state — then wipe the store dirs and re-run dkg",
        describe(.reports)
    )]
    NoQuorum {
        threshold: usize,
        reports: Vec<(u8, Option<PubkeySec1>)>,
    },
    /// A key HAS a quorum but another party reports a different one: the
    /// wallet is alive, so the remedy must never be a wipe of the quorum.
    #[error(
        "cosigners hold shards of different keys ({}), and at least one of those keys \
         has a signing quorum. Do NOT wipe the stores and do NOT re-run dkg: that would \
         destroy a working wallet. Stop the cosigner(s) whose key is not your wallet's, \
         restart, then restore their correct data dir",
        describe(.reports)
    )]
    DivergentKeys {
        reports: Vec<(u8, Option<PubkeySec1>)>,
    },
    /// The retryable variant: fewer than `required` cosigners answered.
    #[error("startup recovery needs {required} reachable cosigners, got {reachable}: {detail}")]
    Transport {
        reachable: usize,
        required: usize,
        detail: String,
    },
}

fn describe(reports: &[(u8, Option<PubkeySec1>)]) -> String {
    reports
        .iter()
        .map(|(party, public_key)| match public_key {
            Some(pk) => format!("cosigner{party}: {pk}"),
            None => format!("cosigner{party}: no shard"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Probe every cosigner; require at least `threshold` reachable ("any t", so
/// the system also boots with a preferred party down) and full agreement
/// among those that answered.
pub async fn recover_active(
    http: &reqwest::Client,
    cosigners: &[(u8, Url)],
    threshold: usize,
) -> Result<Option<PubkeySec1>, RecoverError> {
    let probes = cosigners
        .iter()
        .map(|(party, url)| async move { (*party, fetch_signer(http, url).await) });
    let results = futures_util::future::join_all(probes).await;

    let mut reports: Vec<(u8, Option<PubkeySec1>)> = Vec::with_capacity(results.len());
    let mut unreachable: Vec<String> = Vec::new();
    for (party, result) in results {
        match result {
            Ok(public_key) => reports.push((party, public_key)),
            Err(e) => {
                tracing::warn!(
                    party,
                    error = %e,
                    "cosigner unreachable during startup recovery (tolerated — party may be cold)"
                );
                unreachable.push(format!("cosigner{party}: {e}"));
            }
        }
    }
    if reports.len() < threshold {
        return Err(RecoverError::Transport {
            reachable: reports.len(),
            required: threshold,
            detail: unreachable.join("; "),
        });
    }
    let Some(consensus) = consensus(&reports, threshold)? else {
        return Ok(None);
    };
    for (party, public_key) in &reports {
        if public_key.is_none() {
            tracing::warn!(
                party,
                "cosigner reachable but has no shard — it cannot sign and /v1/recover will refuse; \
                 a lost shard needs a migration (RUN.md, recovery runbook)"
            );
        }
    }
    Ok(Some(consensus))
}

/// A t-quorum of AGREEING shards is authoritative; a reachable party with an
/// empty store is then a lost shard (a rebuilt host), not evidence of a torn
/// DKG — refusing to start here would block signing with the survivors.
/// Divergent public keys, or shards without a t-quorum, remain fatal, but as
/// distinct errors: only one of them may ever lead to a wipe.
fn consensus(
    reports: &[(u8, Option<PubkeySec1>)],
    threshold: usize,
) -> Result<Option<PubkeySec1>, RecoverError> {
    let keys: Vec<PubkeySec1> = reports.iter().filter_map(|(_, pk)| *pk).collect();
    let Some(first) = keys.first() else {
        return Ok(None);
    };
    let has_quorum = |key: &PubkeySec1| keys.iter().filter(|k| *k == key).count() >= threshold;
    if !keys.iter().any(has_quorum) {
        return Err(RecoverError::NoQuorum {
            threshold,
            reports: reports.to_vec(),
        });
    }
    if keys.iter().any(|k| k != first) {
        return Err(RecoverError::DivergentKeys {
            reports: reports.to_vec(),
        });
    }
    Ok(Some(*first))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Option<PubkeySec1> {
        let mut bytes = [byte; 33];
        bytes[0] = 0x02;
        Some(PubkeySec1::from_slice(&bytes).unwrap())
    }

    #[test]
    fn a_quorum_on_one_key_wins_even_beside_a_lost_shard() {
        assert_eq!(consensus(&[(0, None), (1, None)], 2).unwrap(), None);
        let reports = [(0, key(1)), (1, None), (2, key(1))];
        assert_eq!(consensus(&reports, 2).unwrap(), key(1));
    }

    /// The rebuilt-host case: the cold party may hold the second shard, so
    /// the message must put "bring everyone online" before any wipe.
    #[test]
    fn a_lone_shard_asks_for_the_offline_parties_before_any_wipe() {
        let err = consensus(&[(0, key(1)), (1, None)], 2).unwrap_err();
        assert!(matches!(err, RecoverError::NoQuorum { .. }), "{err}");
        assert!(err.to_string().contains("bring every cosigner online"));
    }

    /// The fund-loss case: a working wallet plus one stale party must never
    /// be answered with "wipe the stores and re-run dkg".
    #[test]
    fn a_stale_party_beside_a_live_quorum_never_suggests_a_wipe() {
        let err = consensus(&[(0, key(1)), (1, key(1)), (2, key(2))], 2).unwrap_err();
        assert!(matches!(err, RecoverError::DivergentKeys { .. }), "{err}");
        let msg = err.to_string();
        assert!(msg.contains("Do NOT wipe"), "{msg}");
        assert!(!msg.contains("then wipe"), "{msg}");
    }
}
