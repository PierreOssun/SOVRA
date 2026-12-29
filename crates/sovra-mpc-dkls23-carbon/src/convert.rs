//! The single place where the two id/point vocabularies meet: 0xCarbon's
//! 1-based [`PartyIndex`] vs sovra's 0-based `u8` party ids, and k256-0.14
//! curve points vs the byte-level [`PubkeySec1`]. Nothing outside this module
//! may add or subtract 1, and no k256-0.14 type may cross the crate boundary.

use dkls23_secp256k1::protocols::{Parameters, PartyIndex};
use elliptic_curve::sec1::ToSec1Point;
use sovra_mpc::{MpcError, PartyContext};
use sovra_types::PubkeySec1;

/// Validate the context against scheme bounds and translate it into the
/// library's vocabulary — every ceremony's first step, before any relay
/// traffic (mirrors the silence backend's `keygen_setup` checks; the
/// `2 <= t <= n` bound itself lives in `Parameters::new`).
pub(crate) fn scheme(ctx: &PartyContext) -> Result<(Parameters, PartyIndex), MpcError> {
    let n = ctx.party_vks.len();
    if !(2..=255).contains(&n) {
        return Err(MpcError::Dkg(format!(
            "roster must have 2..=255 parties, has {n}"
        )));
    }
    if usize::from(ctx.party_id) >= n {
        return Err(MpcError::Dkg(format!(
            "party id {} out of range for {n} parties",
            ctx.party_id
        )));
    }
    let parameters = Parameters::new(ctx.threshold, n as u8)
        .map_err(|e| MpcError::Dkg(format!("invalid scheme {}-of-{n}: {e}", ctx.threshold)))?;
    Ok((parameters, cidx(ctx.party_id)))
}

/// Sovra party id (0-based) → 0xCarbon index (1-based).
///
/// Infallible by invariant: rosters are `Vec`-indexed by id, so an id is
/// always < n ≤ 255 and the +1 cannot overflow — a 255 here means the caller
/// skipped roster validation, which is a bug worth the panic.
pub fn cidx(party_id: u8) -> PartyIndex {
    PartyIndex::new(party_id.wrapping_add(1)).expect("party id 255 cannot exist in a valid roster")
}

/// 0xCarbon index (1-based) → sovra party id (0-based).
pub fn sidx(index: PartyIndex) -> u8 {
    index.as_u8() - 1 // never underflows: PartyIndex rejects 0 at construction
}

/// Compressed SEC1 encoding of a k256-0.14 public key — the only way curve
/// points leave this crate.
pub fn compress_pk(pk: &k256::AffinePoint) -> PubkeySec1 {
    PubkeySec1::from_slice(pk.to_sec1_point(true).as_bytes())
        .expect("a curve point always compresses to a valid 33-byte SEC1 key")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::contexts;

    #[test]
    fn index_mapping_roundtrips_across_the_full_domain() {
        for id in 0..=254u8 {
            assert_eq!(sidx(cidx(id)), id);
        }
    }

    #[test]
    #[should_panic(expected = "valid roster")]
    fn party_id_255_panics() {
        cidx(255);
    }

    /// Known multiples of the generator, one per parity.
    #[test]
    fn compress_pk_matches_known_points() {
        use elliptic_curve::group::CurveAffine;
        for (k, expected) in [
            (
                7u64,
                "0x025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc",
            ),
            (
                6,
                "0x03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556",
            ),
        ] {
            let point = k256::AffinePoint::generator() * k256::Scalar::from(k);
            assert_eq!(compress_pk(&point.to_affine()).to_string(), expected);
        }
    }

    #[test]
    fn scheme_refuses_out_of_bounds_contexts() {
        let (params, index) = scheme(&contexts(2, 3)[2]).unwrap();
        assert_eq!((params.threshold, params.share_count), (2, 3));
        assert_eq!(sidx(index), 2);

        for (t, n) in [(1u8, 3u8), (4, 3), (0, 2)] {
            assert!(scheme(&contexts(t, n)[0]).is_err(), "{t}-of-{n}");
        }
        let mut alone = contexts(2, 2).remove(0);
        alone.party_vks.truncate(1);
        assert!(scheme(&alone).is_err(), "one-party roster");
        let mut stranger = contexts(2, 2).remove(0);
        stranger.party_id = 2;
        assert!(scheme(&stranger).is_err(), "id outside the roster");
        let mut crowd = contexts(2, 2).remove(0);
        crowd.party_vks = vec![crowd.party_vks[0]; 256];
        assert!(scheme(&crowd).is_err(), "n does not fit the wire's u8");
    }
}
