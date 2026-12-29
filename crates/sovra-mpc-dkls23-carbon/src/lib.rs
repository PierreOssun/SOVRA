//! 0xCarbon DKLs23 MPC backend: implements the `sovra-mpc` [`PartyRunner`]
//! seam over the `dkls23-secp256k1` crate, replacing the Silence Labs
//! backend (Apache-2.0/MIT vs non-commercial — the migration's raison
//! d'être). Unlike sl-dkls23, this library brings no transport security of
//! its own: every round travels in sovra's signed/sealed envelope via
//! [`Exchange`](sovra_mpc::Exchange).
//!
//! All three ceremonies are live: keygen, sign, and the all-parties
//! proactive refresh (lost-shard recovery is a product flow — degraded
//! signing + fresh DKG — not a protocol operation).

// Private on purpose: k256-0.14 types (`Party`, `AffinePoint`) must never
// cross the crate boundary — the workspace k256 is 0.13 and the two
// generations don't share types. Everything external goes through
// [`CarbonRunner`]'s byte-level API.
mod convert;
mod inprocess;
mod keygen;
mod refresh;
mod rounds;
mod shard;
mod sign;
#[cfg(test)]
pub(crate) mod testutil;

use alloy_primitives::B256;
use dkls23_secp256k1::protocols::{Abort, AbortKind, AbortReason};
pub use inprocess::InProcessBackend;
use sovra_mpc::{EnvelopeRelay, MpcError, PartyContext, PartyRunner, op};
use sovra_types::{EcdsaParts, KeyShare, PubkeySec1};

/// The seam error variant an operation's failures surface as — mirrors how
/// the silence backend labeled them (sign errors are not "dkg failed").
pub(crate) fn fail(op: u8) -> fn(String) -> MpcError {
    if op == op::SIGN {
        MpcError::Sign
    } else {
        MpcError::Dkg
    }
}

/// Serialize a 0xCarbon protocol struct for an envelope payload.
pub(crate) fn ser<T: serde::Serialize>(value: &T) -> Vec<u8> {
    bincode::serialize(value).expect("protocol structs have no unserializable state")
}

/// Deserialize a peer's payload, attributing failure to the sender.
pub(crate) fn de<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    from: u8,
    what: &str,
    op: u8,
) -> Result<T, MpcError> {
    bincode::deserialize(bytes)
        .map_err(|_| fail(op)(format!("party {from} sent an undecodable {what}")))
}

/// Map a protocol abort to the seam error. `BanCounterparty` is the one
/// abort that must not look routine: the paper mandates permanently
/// excluding the flagged party — re-running with them enables key
/// extraction over repeated sessions — so it is named loudly in both the
/// log and the error.
pub(crate) fn map_abort(op: u8, abort: Abort) -> MpcError {
    let reason = describe(&abort.reason);
    if let AbortKind::BanCounterparty(p) = abort.kind {
        let banned = convert::sidx(p);
        tracing::error!(
            banned,
            "DKLs23 abort mandates permanently banning this party — do NOT re-run ceremonies with this roster"
        );
        fail(op)(format!(
            "aborted; party {banned} must be permanently banned before any retry: {reason}"
        ))
    } else {
        fail(op)(reason)
    }
}

/// An abort reason in sovra's party ids. The library's own text counts
/// parties from 1, so passing it through would name the wrong machine.
fn describe(reason: &AbortReason) -> String {
    use AbortReason::*;
    let (what, party) = match reason {
        InvalidPartyIndex { index } => ("index out of range:", index),
        DuplicateCounterparty { index } => ("duplicate counterparty:", index),
        MissingMulState { counterparty } => ("missing multiplication state for", counterparty),
        MisroutedMessage {
            expected_receiver,
            actual_receiver,
        } => {
            return format!(
                "message addressed to party {}, expected party {}",
                convert::sidx(*actual_receiver),
                convert::sidx(*expected_receiver)
            );
        }
        UnexpectedSender { sender } => ("unexpected message from", sender),
        DuplicateSender { sender } => ("duplicate message from", sender),
        MissingMessageFromParty { party } => ("missing message from", party),
        SessionBindingMismatch { counterparty } => (
            "different signing session (or shard generation) at",
            counterparty,
        ),
        ProofVerificationFailed { counterparty } => ("proof verification failed for", counterparty),
        CommitmentMismatch { counterparty } => ("commitment mismatch for", counterparty),
        TrivialInstancePoint { counterparty } => ("trivial instance point from", counterparty),
        MissingCommittedPoint { party } => ("missing committed point for", party),
        OtConsistencyCheckFailed { counterparty } => {
            ("OT consistency check failed for", counterparty)
        }
        MultiplicationVerificationFailed {
            counterparty,
            detail,
        } => {
            return format!(
                "multiplication verification failed for party {}: {detail}",
                convert::sidx(*counterparty)
            );
        }
        GammaUInconsistency { counterparty } => ("gamma-u inconsistency for", counterparty),
        ZeroShareDecommitFailed { counterparty } => {
            ("zero-share decommitment failed for", counterparty)
        }
        ChainCodeCommitmentFailed { party } => ("chain code commitment failed for", party),
        InvalidLocalState {
            counterparty,
            detail,
        } => {
            return format!(
                "invalid local state for party {}: {detail}",
                convert::sidx(*counterparty)
            );
        }
        // The rest name no party. The enum is non-exhaustive: a variant added
        // by a library bump lands here, so say whose numbers it would use.
        other => {
            let text = other.to_string();
            return if text.contains("party") {
                format!("{text} (library numbering: subtract 1 for the party id)")
            } else {
                text
            };
        }
    };
    format!("{what} party {}", convert::sidx(*party))
}

/// Bump whenever a library or codec change stops parties on the old and new
/// build from completing a ceremony together, so the DKG/refresh pre-flight
/// can name the mismatch instead of failing mid-protocol.
/// 2 = dkls23 0.6.x (session-bound messages; signing breaks too, not only
/// ceremonies). 1 = dkls23 0.5.2 (new base-OT point). Builds before it report 0.
pub const CEREMONY_VERSION: u8 = 2;

/// The 0xCarbon-backed [`PartyRunner`]. Stateless: every ceremony's inputs
/// arrive via [`PartyContext`] and the shard bytes.
#[derive(Clone, Copy, Default)]
pub struct CarbonRunner;

impl PartyRunner for CarbonRunner {
    async fn keygen(
        &self,
        ctx: &PartyContext,
        relay: &mut impl EnvelopeRelay,
    ) -> Result<(KeyShare, PubkeySec1), MpcError> {
        keygen::keygen_party(ctx, relay).await
    }

    async fn sign(
        &self,
        ctx: &PartyContext,
        share: &KeyShare,
        digest: B256,
        subset: &[u8],
        relay: &mut impl EnvelopeRelay,
    ) -> Result<EcdsaParts, MpcError> {
        sign::sign_party(ctx, share, digest, subset, relay).await
    }

    async fn refresh(
        &self,
        ctx: &PartyContext,
        share: &KeyShare,
        public_key: &PubkeySec1,
        relay: &mut impl EnvelopeRelay,
    ) -> Result<(KeyShare, PubkeySec1), MpcError> {
        refresh::refresh_party(ctx, share, public_key, relay).await
    }

    fn public_key_of(&self, share: &KeyShare) -> Result<PubkeySec1, MpcError> {
        Ok(convert::compress_pk(&shard::decode(share)?.pk))
    }
}

#[cfg(test)]
mod tests {
    use dkls23_secp256k1::protocols::{Parameters, re_key::re_key};

    use super::*;
    use crate::convert::{cidx, compress_pk};

    /// Mint valid `Party` values locally via 0xCarbon's trusted-dealer
    /// re-key — full shard state, zero network, zero DKG.
    fn mint(threshold: u8, share_count: u8) -> Vec<dkls23_secp256k1::Party> {
        let params = Parameters::new(threshold, share_count).expect("valid scheme");
        let secret = k256::Scalar::from(0xC0FFEEu64);
        let (parties, _) = re_key::<k256::Secp256k1>(
            &params,
            b"sovra-mc2-test",
            &secret,
            None,
            dkls23_secp256k1::compute_eth_address,
        );
        parties
    }

    #[test]
    fn shard_roundtrip_preserves_identity_scheme_and_key() {
        for party in mint(2, 3) {
            let decoded = shard::decode(&shard::encode(&party)).expect("roundtrip");
            assert_eq!(decoded.party_index, party.party_index);
            assert_eq!(decoded.parameters.threshold, 2);
            assert_eq!(decoded.parameters.share_count, 3);
            assert_eq!(compress_pk(&decoded.pk), compress_pk(&party.pk));
            assert_eq!(decoded.session_id, party.session_id);
        }
    }

    #[test]
    fn decode_names_foreign_and_future_shards() {
        // An sl-era shard (raw bytes, no magic) and a future-version shard
        // must both fail closed — Deserialize, not garbage-in-garbage-out.
        assert!(matches!(
            shard::decode(&KeyShare::from(vec![0u8; 64])),
            Err(MpcError::Deserialize)
        ));
        let mut future = shard::encode(&mint(2, 2).remove(0)).0;
        future[4] = 2; // bump the version byte
        assert!(matches!(
            shard::decode(&KeyShare::from(future)),
            Err(MpcError::Deserialize)
        ));
        assert!(matches!(
            shard::decode(&KeyShare::from(b"SVR".to_vec())),
            Err(MpcError::Deserialize)
        ));
    }

    #[test]
    fn decode_for_rejects_wrong_party_and_wrong_scheme() {
        let party1 = mint(2, 3).remove(1); // 0xCarbon index 2 == sovra id 1
        let share = shard::encode(&party1);
        shard::decode_for(&share, 1, 2, 3, op::DKG).expect("matching context");
        assert!(
            shard::decode_for(&share, 0, 2, 3, op::DKG).is_err(),
            "wrong party"
        );
        assert!(
            shard::decode_for(&share, 1, 3, 3, op::DKG).is_err(),
            "wrong threshold"
        );
        assert!(
            shard::decode_for(&share, 1, 2, 4, op::DKG).is_err(),
            "wrong share count"
        );
    }

    /// What a half-written file or a wrong store leaves behind.
    #[test]
    fn truncated_shards_never_decode() {
        let bytes = shard::encode(&mint(2, 2).remove(0)).0;
        for len in [0, 4, 5, 6, bytes.len() / 2, bytes.len() - 1] {
            let cut = KeyShare::from(bytes[..len].to_vec());
            assert!(
                matches!(shard::decode(&cut), Err(MpcError::Deserialize)),
                "{len} bytes"
            );
        }
    }

    /// Retrying with a banned party can leak the key, so the operator must
    /// read which one it is, in sovra's 0-based ids.
    #[test]
    fn a_ban_abort_names_the_party_and_a_routine_one_does_not() {
        let reason = || AbortReason::MultiplicationVerificationFailed {
            counterparty: cidx(2),
            detail: "bad check".into(),
        };
        let banned = map_abort(op::SIGN, Abort::ban(cidx(0), cidx(2), reason()));
        assert!(matches!(banned, MpcError::Sign(_)));
        let shown = banned.to_string();
        assert!(
            shown.contains("party 2 must be permanently banned")
                && shown.contains("failed for party 2: bad check")
                && !shown.contains("party 3"),
            "{shown}"
        );
        let routine = map_abort(op::DKG, Abort::recoverable(cidx(0), reason()));
        assert!(matches!(routine, MpcError::Dkg(_)));
        assert!(!routine.to_string().contains("banned"), "{routine}");
    }

    #[test]
    fn abort_reasons_use_sovra_party_ids() {
        for (reason, expected) in [
            (
                AbortReason::SessionBindingMismatch {
                    counterparty: cidx(0),
                },
                "party 0",
            ),
            (
                AbortReason::MisroutedMessage {
                    expected_receiver: cidx(0),
                    actual_receiver: cidx(1),
                },
                "addressed to party 1, expected party 0",
            ),
            (AbortReason::TrivialPublicKey, "trivial public key"),
        ] {
            let shown = describe(&reason);
            assert!(shown.contains(expected), "{shown}");
            assert!(!shown.contains("library numbering"), "{shown}");
        }
    }

    #[test]
    fn an_undecodable_payload_blames_its_sender() {
        let err = de::<u64>(&[1, 2], 1, "round-1 fragment", op::SIGN).unwrap_err();
        assert!(matches!(err, MpcError::Sign(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("party 1") && msg.contains("round-1 fragment"),
            "{msg}"
        );
    }
}
