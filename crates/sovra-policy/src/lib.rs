//! Pure signing policy for a cosigner: a decoded transaction view goes in, a
//! verdict comes out. No I/O and no TOML dependency — the cosigner reads the
//! file and hands the string to serde — so evaluation is exhaustively
//! unit-testable and the crate stays lean enough for an embedded build.
//! The view is `sovra_network::TxView`, a network-tagged enum: `evaluate`
//! matches on it exhaustively, so a new network cannot slip past policy —
//! it fails to compile until this crate decides its rules.
//!
//! The grammar is fail-closed at every edge: every field is required (except
//! `allow_contract_creation`, whose absence means deny, and `max_fee_wei`,
//! whose absence applies the value ceiling to fees too) and a misspelled key
//! refuses to parse (`deny_unknown_fields`), an empty recipient list denies
//! everyone, and only an explicit `"*"` opens a
//! dimension. `max_value_wei` is a decimal *string* — a TOML integer is i64
//! and would silently cap a ceiling at ~9.2 ETH in wei.
//! Pattern: parse, don't validate — a `Policy` can only exist fully formed.

use alloy_primitives::{Address, U256};
use serde::{Deserialize, Deserializer};
pub use sovra_network::{EthTxView, TxView};

/// The outcome of a policy evaluation. A deny carries the first violated
/// rule; the cosigner maps it to a 403 and the orchestrator relays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny(DenyReason),
}

/// Why a transaction was refused. `Display` (via thiserror) is the exact
/// string that crosses the wire in the 403 body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DenyReason {
    #[error("chain id {0} not allowed")]
    ChainId(u64),
    #[error("recipient {0} not allowed")]
    Recipient(Address),
    #[error("value {value} wei exceeds ceiling {max}")]
    ValueCeiling { value: U256, max: U256 },
    #[error("maximum fee {fee} wei exceeds fee ceiling {max}")]
    FeeCeiling { fee: U256, max: U256 },
    #[error("calldata not allowed")]
    Calldata,
    #[error("contract creation not allowed")]
    ContractCreation,
}

/// `allowed_recipients` in the TOML: a list of addresses, or the single
/// entry `"*"`. An empty list is a valid policy that denies every recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipients {
    Any,
    List(Vec<Address>),
}

impl<'de> Deserialize<'de> for Recipients {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Vec::<String>::deserialize(d)?;
        if raw.iter().any(|s| s == "*") {
            // "*" alongside addresses is almost certainly a mistake — refuse
            // rather than guess which half the operator meant.
            if raw.len() > 1 {
                return Err(serde::de::Error::custom(
                    "\"*\" must be the only allowed_recipients entry",
                ));
            }
            return Ok(Recipients::Any);
        }
        raw.iter()
            .map(|s| {
                s.parse::<Address>()
                    .map_err(|e| serde::de::Error::custom(format!("bad address {s}: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Recipients::List)
    }
}

/// One cosigner's local signing policy, deserialized from its TOML file.
/// The cosigners' policies may legitimately differ — heterogeneous
/// policy mirroring heterogeneous trust is the point of enforcing at each
/// shard.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub allowed_chain_ids: Vec<u64>,
    pub allowed_recipients: Recipients,
    #[serde(deserialize_with = "u256_from_dec_string")]
    pub max_value_wei: U256,
    /// Ceiling on gas limit × maximum gas price. The fee is paid on top of
    /// the value, so without a limit a zero-value transfer could spend the
    /// whole wallet. Absent means `max_value_wei` applies, so policy files
    /// written before this key existed still load, and are still bounded.
    #[serde(default, deserialize_with = "some_u256_from_dec_string")]
    pub max_fee_wei: Option<U256>,
    pub allow_calldata: bool,
    /// The one defaulted field: absent means `false`, so every policy file
    /// written before this knob existed keeps denying creation unchanged.
    /// Note creation carries init code in `data`, so allowing it in practice
    /// also requires `allow_calldata = true`.
    #[serde(default)]
    pub allow_contract_creation: bool,
}

/// A TOML integer deserializes through i64 and caps at ~9.2 ETH in wei;
/// requiring a string keeps large ceilings representable and the intent
/// explicit. Accepts what `U256: FromStr` accepts (decimal, or 0x-hex).
fn u256_from_dec_string<'de, D: Deserializer<'de>>(d: D) -> Result<U256, D::Error> {
    let s = String::deserialize(d)?;
    s.parse::<U256>().map_err(serde::de::Error::custom)
}

/// `default` covers an absent key; a present one must parse.
fn some_u256_from_dec_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<U256>, D::Error> {
    u256_from_dec_string(d).map(Some)
}

impl Policy {
    /// Evaluate one decoded transaction against this policy. Exhaustive on
    /// the network tag: a new network variant is a compile error here until
    /// its rules exist.
    pub fn evaluate(&self, view: &TxView<'_>) -> Verdict {
        match view {
            TxView::Ethereum(tx) => self.evaluate_ethereum(tx),
        }
    }

    /// Fixed check order (chain, destination shape, recipient, value,
    /// calldata, fee) so the reported reason is deterministic; the first
    /// violation wins.
    fn evaluate_ethereum(&self, tx: &EthTxView<'_>) -> Verdict {
        if !self.allowed_chain_ids.contains(&tx.chain_id) {
            return Verdict::Deny(DenyReason::ChainId(tx.chain_id));
        }
        match tx.to {
            // Creation has no recipient to allowlist — the knob is the
            // whole decision (value ceiling and calldata still apply below).
            None if !self.allow_contract_creation => {
                return Verdict::Deny(DenyReason::ContractCreation);
            }
            None => {}
            Some(to) => match &self.allowed_recipients {
                Recipients::Any => {}
                // An empty list falls through to Deny for every address.
                Recipients::List(allowed) if allowed.contains(&to) => {}
                Recipients::List(_) => return Verdict::Deny(DenyReason::Recipient(to)),
            },
        }
        if tx.value > self.max_value_wei {
            return Verdict::Deny(DenyReason::ValueCeiling {
                value: tx.value,
                max: self.max_value_wei,
            });
        }
        if !self.allow_calldata && !tx.data.is_empty() {
            return Verdict::Deny(DenyReason::Calldata);
        }
        let max = self.max_fee_wei.unwrap_or(self.max_value_wei);
        if tx.max_fee > max {
            return Verdict::Deny(DenyReason::FeeCeiling {
                fee: tx.max_fee,
                max,
            });
        }
        Verdict::Allow
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    const RECIPIENT: Address = address!("1111111111111111111111111111111111111111");
    const OTHER: Address = address!("2222222222222222222222222222222222222222");

    fn policy() -> Policy {
        Policy {
            allowed_chain_ids: vec![11155111],
            allowed_recipients: Recipients::List(vec![RECIPIENT]),
            max_value_wei: U256::from(1_000_000u64),
            max_fee_wei: Some(U256::from(500u64)),
            allow_calldata: false,
            allow_contract_creation: false,
        }
    }

    fn tx(chain_id: u64, to: Option<Address>, value: u64, data: &'static [u8]) -> TxView<'static> {
        TxView::Ethereum(EthTxView {
            chain_id,
            to,
            value: U256::from(value),
            max_fee: U256::from(500u64), // exactly at the ceiling
            data,
        })
    }

    #[test]
    fn allows_value_exactly_at_ceiling() {
        let v = policy().evaluate(&tx(11155111, Some(RECIPIENT), 1_000_000, &[]));
        assert_eq!(v, Verdict::Allow);
    }

    #[test]
    fn denies_contract_creation() {
        let v = policy().evaluate(&tx(11155111, None, 1, &[]));
        assert_eq!(v, Verdict::Deny(DenyReason::ContractCreation));
    }

    #[test]
    fn creation_knob_allows_creation() {
        let mut p = policy();
        p.allow_contract_creation = true;
        p.allow_calldata = true; // init code travels in `data`
        let v = p.evaluate(&tx(11155111, None, 1, b"\x60\x80"));
        assert_eq!(v, Verdict::Allow);
    }

    #[test]
    fn creation_still_subject_to_calldata_knob() {
        let mut p = policy();
        p.allow_contract_creation = true;
        let v = p.evaluate(&tx(11155111, None, 1, b"\x60\x80"));
        assert_eq!(v, Verdict::Deny(DenyReason::Calldata));
    }

    #[test]
    fn denies_unlisted_recipient() {
        let v = policy().evaluate(&tx(11155111, Some(OTHER), 1, &[]));
        assert_eq!(v, Verdict::Deny(DenyReason::Recipient(OTHER)));
    }

    #[test]
    fn empty_recipient_list_denies_everyone() {
        let mut p = policy();
        p.allowed_recipients = Recipients::List(vec![]);
        let v = p.evaluate(&tx(11155111, Some(RECIPIENT), 1, &[]));
        assert_eq!(v, Verdict::Deny(DenyReason::Recipient(RECIPIENT)));
    }

    #[test]
    fn wildcard_allows_any_recipient() {
        let mut p = policy();
        p.allowed_recipients = Recipients::Any;
        assert_eq!(
            p.evaluate(&tx(11155111, Some(OTHER), 1, &[])),
            Verdict::Allow
        );
    }

    #[test]
    fn denies_value_over_ceiling() {
        let v = policy().evaluate(&tx(11155111, Some(RECIPIENT), 1_000_001, &[]));
        assert_eq!(
            v,
            Verdict::Deny(DenyReason::ValueCeiling {
                value: U256::from(1_000_001u64),
                max: U256::from(1_000_000u64),
            })
        );
    }

    #[test]
    fn denies_calldata_when_disallowed() {
        let v = policy().evaluate(&tx(11155111, Some(RECIPIENT), 1, b"\x01"));
        assert_eq!(v, Verdict::Deny(DenyReason::Calldata));
    }

    #[test]
    fn allows_calldata_when_enabled() {
        let mut p = policy();
        p.allow_calldata = true;
        let v = p.evaluate(&tx(11155111, Some(RECIPIENT), 1, b"\x01"));
        assert_eq!(v, Verdict::Allow);
    }

    #[test]
    fn first_violation_wins() {
        // Wrong chain AND over ceiling: the fixed check order reports chain.
        let v = policy().evaluate(&tx(1, Some(RECIPIENT), 2_000_000, &[]));
        assert_eq!(v, Verdict::Deny(DenyReason::ChainId(1)));
    }

    #[test]
    fn the_fee_has_its_own_ceiling_or_shares_the_value_one() {
        let paying = |fee: u64| {
            TxView::Ethereum(EthTxView {
                chain_id: 11155111,
                to: Some(RECIPIENT),
                value: U256::ZERO,
                max_fee: U256::from(fee),
                data: &[],
            })
        };
        let denied = |fee: u64, max: u64| {
            Verdict::Deny(DenyReason::FeeCeiling {
                fee: U256::from(fee),
                max: U256::from(max),
            })
        };
        let mut p = policy();
        assert_eq!(p.evaluate(&paying(500)), Verdict::Allow);
        assert_eq!(p.evaluate(&paying(501)), denied(501, 500));
        p.max_fee_wei = None;
        assert_eq!(p.evaluate(&paying(1_000_000)), Verdict::Allow);
        assert_eq!(p.evaluate(&paying(1_000_001)), denied(1_000_001, 1_000_000));
    }

    // -- TOML grammar ------------------------------------------------------

    #[test]
    fn parses_policy_with_ceiling_beyond_u64() {
        let p: Policy = toml::from_str(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["0x1111111111111111111111111111111111111111"]
            max_value_wei = "36893488147419103232" # 2^65
            allow_calldata = false
            "#,
        )
        .unwrap();
        assert_eq!(p.max_value_wei, U256::from(2u8).pow(U256::from(65u8)));
        assert_eq!(p.allowed_recipients, Recipients::List(vec![RECIPIENT]));
    }

    #[test]
    fn parses_wildcard_recipients() {
        let p: Policy = toml::from_str(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["*"]
            max_value_wei = "1"
            allow_calldata = false
            "#,
        )
        .unwrap();
        assert_eq!(p.allowed_recipients, Recipients::Any);
    }

    #[test]
    fn rejects_integer_ceiling() {
        // A TOML integer is i64 — the silent ~9.2 ETH cap the string avoids.
        let r = toml::from_str::<Policy>(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["*"]
            max_value_wei = 1000000
            allow_calldata = false
            "#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn rejects_wildcard_mixed_with_addresses() {
        let r = toml::from_str::<Policy>(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["*", "0x1111111111111111111111111111111111111111"]
            max_value_wei = "1"
            allow_calldata = false
            "#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn absent_creation_knob_defaults_to_deny() {
        // The pre-knob policy file grammar must keep parsing byte-for-byte,
        // and keep refusing creation.
        let p: Policy = toml::from_str(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["*"]
            max_value_wei = "1"
            allow_calldata = true
            "#,
        )
        .unwrap();
        assert!(!p.allow_contract_creation);
        assert_eq!(
            p.evaluate(&tx(11155111, None, 1, b"\x01")),
            Verdict::Deny(DenyReason::ContractCreation)
        );
    }

    #[test]
    fn rejects_missing_key() {
        let r = toml::from_str::<Policy>(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["*"]
            max_value_wei = "1"
            "#, // allow_calldata missing
        );
        assert!(r.is_err());
    }

    #[test]
    fn rejects_unknown_key() {
        let r = toml::from_str::<Policy>(
            r#"
            allowed_chain_ids = [11155111]
            allowed_recipients = ["*"]
            max_value_wei = "1"
            allow_calldata = false
            allow_caldata = true # typo must not parse
            "#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn empty_chain_list_denies_every_chain() {
        let mut p = policy();
        p.allowed_chain_ids = vec![];
        let v = p.evaluate(&tx(11155111, Some(RECIPIENT), 1, &[]));
        assert_eq!(v, Verdict::Deny(DenyReason::ChainId(11155111)));
    }

    #[test]
    fn creation_still_subject_to_the_value_ceiling() {
        let mut p = policy();
        p.allow_contract_creation = true;
        p.allow_calldata = true;
        let v = p.evaluate(&tx(11155111, None, 1_000_001, b"\x60\x80"));
        assert!(matches!(v, Verdict::Deny(DenyReason::ValueCeiling { .. })));
    }

    fn parse(recipient: &str, ceiling: &str) -> Result<Policy, toml::de::Error> {
        toml::from_str(&format!(
            "allowed_chain_ids = [1]\nallowed_recipients = [\"{recipient}\"]\n\
             max_value_wei = \"{ceiling}\"\nallow_calldata = false\n"
        ))
    }

    #[test]
    fn rejects_malformed_addresses_naming_the_entry() {
        for bad in ["", "0x1234", "vitalik.eth"] {
            let err = parse(bad, "1").unwrap_err().to_string();
            assert!(err.contains("bad address"), "{err}");
        }
    }

    #[test]
    fn fee_ceiling_is_optional_but_never_ignored_when_malformed() {
        let with = |line: &str| {
            toml::from_str::<Policy>(&format!(
                "allowed_chain_ids = [1]\nallowed_recipients = [\"*\"]\n\
                 max_value_wei = \"1\"\nallow_calldata = false\n{line}"
            ))
        };
        assert_eq!(with("").unwrap().max_fee_wei, None);
        let set = with("max_fee_wei = \"7\"").unwrap();
        assert_eq!(set.max_fee_wei, Some(U256::from(7)));
        for bad in ["max_fee_wei = \"much\"", "max_fee_wei = 7"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    /// A ceiling that parses to something else than the operator typed is
    /// worse than one that refuses to load.
    #[test]
    fn ceiling_accepts_decimal_or_hex_and_nothing_ambiguous() {
        assert_eq!(parse("*", "16").unwrap().max_value_wei, U256::from(16));
        assert_eq!(parse("*", "0x10").unwrap().max_value_wei, U256::from(16));
        let over_u256 = format!("1{}", "0".repeat(78));
        for bad in ["-1", "1.5", "1e18", "1 ETH", over_u256.as_str()] {
            assert!(parse("*", bad).is_err(), "{bad:?} must not parse");
        }
    }
}
