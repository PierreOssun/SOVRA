//! The single API error type and its mapping to HTTP responses.
//!
//! Why one enum with `#[from]` conversions: handlers use `?` on every domain
//! error (`sovra-eth`, `sovra-mpc`, `sovra-state`) and exactly one place —
//! `IntoResponse` here — decides the status code and what a client may see.
//! Server-side errors return a generic message and log the detail, so
//! internals never leak through the API. Status philosophy: caller mistakes →
//! 4xx, cosigner/RPC failures → 502, broken invariants (cross-check,
//! finalize, storage) → 500. Pattern: error facade at the HTTP boundary.

use alloy_primitives::Address;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sovra_eth::{BroadcastError, DecodeError, PrepareError, PubkeyError};
use sovra_mpc::MpcError;
use sovra_network::TxError;
use sovra_state::StateError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ApiError {
    #[error(transparent)]
    Prepare(#[from] PrepareError),

    #[error("invalid transaction bytes: {0}")]
    InvalidTxBytes(#[from] DecodeError),

    /// The network-generic pipeline's error: the variant carries the HTTP
    /// class (Decode/Validate = caller, Finalize/Pubkey = invariant).
    #[error(transparent)]
    Tx(#[from] TxError),

    #[error("dkg already initialized")]
    DkgAlreadyInitialized,

    #[error("dkg not initialized")]
    DkgNotInitialized,

    #[error("no active dkg generation")]
    DkgNotFound,

    #[error("another signing operation is in progress")]
    SigningInProgress,

    #[error(transparent)]
    Mpc(#[from] MpcError),

    #[error(transparent)]
    State(#[from] StateError),

    /// The stored/agreed pubkey fails point decoding — a broken invariant
    /// (the MPC layer only ever emits valid keys), never a caller mistake.
    #[error(transparent)]
    Pubkey(#[from] PubkeyError),

    #[error(transparent)]
    Broadcast(#[from] BroadcastError),

    #[error("signed transaction recovers to {recovered}, active signer is {active}")]
    BroadcastSignerMismatch { recovered: Address, active: Address },
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::Prepare(PrepareError::Enrich(_)) => {
                (StatusCode::BAD_GATEWAY, "rpc enrichment failed".to_string())
            }
            ApiError::Prepare(_)
            | ApiError::InvalidTxBytes(_)
            | ApiError::Tx(TxError::Decode(_) | TxError::Validate(_)) => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            ApiError::Tx(TxError::Finalize(_)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "signature verification failed".to_string(),
            ),
            ApiError::Tx(TxError::Pubkey(_)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "active public key is invalid".to_string(),
            ),

            ApiError::DkgAlreadyInitialized
            | ApiError::DkgNotInitialized
            | ApiError::SigningInProgress => (StatusCode::CONFLICT, self.to_string()),

            ApiError::DkgNotFound => (StatusCode::NOT_FOUND, self.to_string()),

            ApiError::Mpc(MpcError::Deserialize) | ApiError::State(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal storage error".to_string(),
            ),
            ApiError::Mpc(MpcError::PartyMismatch(_)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "cosigner cross-check failed".to_string(), // a party is lying or misconfigured — not a gateway blip
            ),
            // One veto from any *selected* party is final — subset selection
            // happens before asking, never after (a veto must not trigger
            // failover). The body below names who and why.
            ApiError::Mpc(MpcError::Rejected { .. }) => {
                (StatusCode::FORBIDDEN, "policy denied".to_string())
            }
            ApiError::Mpc(_) => (StatusCode::BAD_GATEWAY, "mpc protocol failed".to_string()),
            ApiError::Pubkey(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "active public key is invalid".to_string(),
            ),

            // The node's rejection reason is about the caller's tx ("nonce
            // too low", "insufficient funds") — actionable, not an internal.
            ApiError::Broadcast(BroadcastError::Rejected(_))
            | ApiError::BroadcastSignerMismatch { .. } => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            ApiError::Broadcast(BroadcastError::Rpc(_)) => {
                (StatusCode::BAD_GATEWAY, "rpc broadcast failed".to_string())
            }
            ApiError::Broadcast(BroadcastError::HashMismatch { .. }) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "broadcast verification failed".to_string(),
            ),
        };

        if status.is_server_error() {
            tracing::error!(err = %self, %status, "request failed");
        }

        // The one body that carries structure: a policy 403 attributes every
        // veto to its party so the caller knows which cosigner said no.
        let body = match &self {
            ApiError::Mpc(MpcError::Rejected { vetoes }) => serde_json::json!({
                "error": message,
                "vetoes": vetoes
                    .iter()
                    .map(|v| serde_json::json!({ "party": v.party, "reason": v.reason }))
                    .collect::<Vec<_>>(),
            }),
            _ => serde_json::json!({ "error": message }),
        };
        (status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use sovra_mpc::Veto;

    use super::*;

    /// 5xx bodies are fixed strings: the detail goes to the log only. 4xx
    /// bodies carry the reason, because the caller can act on it.
    #[test]
    fn internal_detail_never_reaches_the_client() {
        const SECRET: &str = "/var/lib/sovra/party0";
        let detail = || SECRET.to_owned();
        for (err, status) in [
            (ApiError::Mpc(MpcError::Transport(detail())), 502),
            (ApiError::Mpc(MpcError::Dkg(detail())), 502),
            (ApiError::Mpc(MpcError::Sign(detail())), 502),
            (ApiError::Mpc(MpcError::PartyMismatch(detail())), 500),
            (ApiError::Mpc(MpcError::Deserialize), 500),
            (ApiError::Tx(TxError::Finalize(detail())), 500),
            (ApiError::Tx(TxError::Pubkey(detail())), 500),
            (ApiError::Pubkey(PubkeyError), 500),
            (ApiError::Tx(TxError::Decode("why".into())), 400),
            (ApiError::Tx(TxError::Validate("why".into())), 400),
            (ApiError::DkgNotFound, 404),
            (ApiError::SigningInProgress, 409),
        ] {
            let shown = err.to_string();
            let (code, body) = render(err);
            assert_eq!(code, status, "{shown}");
            assert!(!body.contains(SECRET), "{body}");
            assert_eq!(body.contains(&shown), status < 500, "{body}");
        }
    }

    #[test]
    fn a_veto_lists_every_party_and_reason() {
        let vetoes = [(0, "ceiling"), (2, "recipient")].map(|(party, reason)| Veto {
            party,
            reason: reason.into(),
        });
        let (code, body) = render(ApiError::Mpc(MpcError::Rejected {
            vetoes: vetoes.into(),
        }));
        assert_eq!(code, 403);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body["vetoes"],
            serde_json::json!([
                { "party": 0, "reason": "ceiling" },
                { "party": 2, "reason": "recipient" },
            ])
        );
    }

    fn render(err: ApiError) -> (u16, String) {
        use http_body_util::BodyExt;
        let (parts, body) = err.into_response().into_parts();
        let body = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(body.collect())
            .unwrap()
            .to_bytes();
        (
            parts.status.as_u16(),
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }
}
