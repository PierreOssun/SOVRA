use alloy_consensus::{
    Transaction, TxEnvelope, TxLegacy, private::alloy_eips::Decodable2718,
    transaction::SignerRecoverable,
};
use alloy_eips::eip2930::AccessListItem;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, b256, bytes};
use alloy_rlp::{Encodable, Header};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use sovra_network::{Network, TxError};
use sovra_types::{EcdsaParts, PubkeySec1};

use crate::{encoding::*, prepare::*, types::*, *};

#[test]
fn returns_the_correct_prepared_tx() {
    let tx_intent = TxIntent {
        chain_id: 11155111,
        nonce: 0,
        kind: TxKind::Call(Default::default()),
        value: Default::default(),
        gas_limit: 1,
        data: Default::default(),
        params: TxParams::Eip1559 {
            max_fee_per_gas: 3,
            max_priority_fee_per_gas: 2,
            access_list: Default::default(),
        },
    };
    let prepared_tx = prepare(tx_intent).unwrap();

    // Pinned before the EthTx refactor: proves the 1559 signing preimage is
    // byte-identical to the TxEip1559-only implementation.
    assert_eq!(
        prepared_tx.signing_hash,
        b256!("0x2b22ba8a95f228787769996a2eb1b4a6f235ef0eb951258a3438aa13f080bfcd")
    );

    let tx_intent2 = TxIntent {
        chain_id: 11155111,
        nonce: 3,
        kind: TxKind::Call(Default::default()),
        value: Default::default(),
        gas_limit: 1,
        data: Default::default(),
        params: TxParams::Eip1559 {
            max_fee_per_gas: 3,
            max_priority_fee_per_gas: 2,
            access_list: Default::default(),
        },
    };
    let prepared_tx = prepare(tx_intent2).unwrap();

    assert_eq!(
        prepared_tx.signing_hash,
        b256!("0x8f6d844ba2949eb9f557f6936c8c948934d9bcacfc56fa181a446f463936968b")
    );
}

#[test]
fn invalid_inputs_return_error() {
    let mut intent = base_intent();
    intent.chain_id = 0;
    assert!(matches!(
        prepare(intent).unwrap_err(),
        PrepareError::ZeroChainId
    ));

    let mut intent = base_intent();
    intent.gas_limit = 0;
    assert!(matches!(
        prepare(intent).unwrap_err(),
        PrepareError::ZeroGasLimit
    ));

    let mut intent = base_intent();
    intent.params = TxParams::Eip1559 {
        max_fee_per_gas: 1,
        max_priority_fee_per_gas: 2,
        access_list: Default::default(),
    };
    assert!(matches!(
        prepare(intent).unwrap_err(),
        PrepareError::MaxPriorityFeeExceedsMaxFee
    ));
}

#[test]
fn validate_rejects_pre_eip155_legacy() {
    let tx = EthTx::Legacy(TxLegacy {
        chain_id: None,
        nonce: 0,
        gas_price: 3,
        gas_limit: 21_000,
        to: TxKind::Call(Address::from([0x11; 20])),
        value: U256::from(1u64),
        input: Bytes::new(),
    });
    assert!(matches!(
        validate_unsigned(&tx).unwrap_err(),
        PrepareError::MissingChainId
    ));
}

#[test]
fn finalize_rejects_wrong_expected_from() {
    let signer = fixed_signer();
    let prepared = prepare(base_intent()).unwrap();
    let (r, s, v) = sign(&prepared, &signer);
    let wrong = Address::from([0xff; 20]);

    assert!(matches!(
        finalize(prepared, r, s, v, wrong).unwrap_err(),
        FinalizeError::AddressMismatch { expected, recovered }
            if expected == wrong && recovered == signer.address()
    ))
}

/// The per-type end-to-end proof: sign, finalize, then decode the broadcast
/// bytes with alloy's own envelope decoder and recover the signer. For
/// legacy this is what catches a wrong EIP-155 `v` (35 + 2·chain_id +
/// parity) — a bad `v` recovers a different address.
#[test]
fn finalize_roundtrips_all_types() {
    for intent in all_type_intents() {
        let signer = fixed_signer();
        let mut intent = intent;
        intent.data = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);
        let prepared = prepare(intent).unwrap();
        let (r, s, v) = sign(&prepared, &signer);

        let signed = finalize(prepared, r, s, v, signer.address()).unwrap();

        let decoded = TxEnvelope::decode_2718(&mut signed.raw.as_ref()).unwrap();
        assert_eq!(decoded.input().as_ref(), &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(decoded.recover_signer().unwrap(), signer.address());
        assert_eq!(*decoded.tx_hash(), signed.tx_hash);

        // The broadcast gate's own decoder must agree with alloy's.
        let redecoded = decode_signed(&signed.raw).unwrap();
        assert_eq!(redecoded, signed);
    }
}

#[test]
fn decoding_roundtrip_all_types() {
    for intent in all_type_intents() {
        let mut intent = intent;
        intent.data = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);
        let prepared = prepare(intent).unwrap();

        let raw = encode_unsigned(&prepared.tx);
        let decoded = decode_unsigned(&raw).unwrap();

        assert_eq!(decoded.tx, prepared.tx);
        assert_eq!(decoded.signing_hash, prepared.signing_hash);
    }
}

#[test]
fn decode_rejects_unsupported_type() {
    // 0x03 (EIP-4844) and 0x04 (EIP-7702) are type bytes EthTx refuses to
    // represent; 0x05 is simply unknown.
    for type_byte in [0x03u8, 0x04, 0x05] {
        let prepared = prepare(base_intent()).unwrap();
        let mut raw = encode_unsigned(&prepared.tx).to_vec();
        raw[0] = type_byte;

        assert!(matches!(
            decode_unsigned(&raw).unwrap_err(),
            DecodeError::UnsupportedType(b) if b == type_byte
        ));
    }
}

#[test]
fn decode_rejects_empty_input() {
    assert!(matches!(
        decode_unsigned(&[]).unwrap_err(),
        DecodeError::Empty
    ));
}

#[test]
fn decode_rejects_trailing_bytes() {
    for intent in all_type_intents() {
        let prepared = prepare(intent).unwrap();
        let mut raw = encode_unsigned(&prepared.tx).to_vec();
        raw.push(0x00);

        assert!(matches!(
            decode_unsigned(&raw).unwrap_err(),
            DecodeError::TrailingBytes
        ));
    }
}

#[test]
fn decode_rejects_truncated_body() {
    let prepared = prepare(base_intent()).unwrap();
    let raw = encode_unsigned(&prepared.tx);
    let truncated = &raw[..raw.len() - 1];

    assert!(matches!(
        decode_unsigned(truncated).unwrap_err(),
        DecodeError::Rlp(_)
    ));
}

#[test]
fn contract_creation_roundtrips() {
    let mut intent = base_intent();
    intent.kind = TxKind::Create;
    intent.data = Bytes::from_static(&[0x60, 0x80]); // init code
    let prepared = prepare(intent).unwrap();
    assert_eq!(prepared.tx.to(), None);

    let decoded = decode_unsigned(&encode_unsigned(&prepared.tx)).unwrap();
    assert_eq!(decoded.tx, prepared.tx);
}

fn intent(params: TxParams) -> TxIntent {
    TxIntent {
        chain_id: 11155111,
        nonce: 0,
        kind: TxKind::Call(Address::from([0x11; 20])),
        value: U256::from(1_000_000_000u64),
        gas_limit: 21_000,
        data: Default::default(),
        params,
    }
}

fn base_intent() -> TxIntent {
    intent(TxParams::Eip1559 {
        max_fee_per_gas: 3,
        max_priority_fee_per_gas: 2,
        access_list: Default::default(),
    })
}

/// One intent per supported tx type, same common fields.
fn all_type_intents() -> [TxIntent; 3] {
    [
        intent(TxParams::Legacy { gas_price: 3 }),
        intent(TxParams::Eip2930 {
            gas_price: 3,
            access_list: Default::default(),
        }),
        base_intent(),
    ]
}

fn fixed_signer() -> PrivateKeySigner {
    let key = b256!("0x0101010101010101010101010101010101010101010101010101010101010101");
    PrivateKeySigner::from_bytes(&key).unwrap()
}

fn sign(prepared: &PreparedTx, signer: &PrivateKeySigner) -> (U256, U256, bool) {
    let sig = signer.sign_hash_sync(&prepared.signing_hash).unwrap();
    (sig.r(), sig.s(), sig.v())
}

/// The worked example from the EIP-155 text: an external oracle for the one
/// format whose unsigned decoder is hand-written here.
#[test]
fn legacy_matches_the_eip155_reference_vector() {
    let prepared = prepare(TxIntent {
        chain_id: 1,
        nonce: 9,
        kind: TxKind::Call(Address::repeat_byte(0x35)),
        value: U256::from(10u64).pow(U256::from(18u64)),
        gas_limit: 21_000,
        data: Default::default(),
        params: TxParams::Legacy {
            gas_price: 20_000_000_000,
        },
    })
    .unwrap();
    assert_eq!(
        prepared.signing_hash,
        b256!("0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53")
    );
    let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x46)).unwrap();
    let (r, s, v) = sign(&prepared, &signer);
    let signed = finalize(prepared, r, s, v, signer.address()).unwrap();
    assert_eq!(
        signed.raw,
        bytes!(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a7640000"
            "8025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276"
            "a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        )
    );
}

#[test]
fn access_lists_survive_the_wire_and_change_the_digest() {
    let access_list = || {
        AccessList(vec![AccessListItem {
            address: Address::repeat_byte(0x22),
            storage_keys: vec![B256::ZERO, B256::repeat_byte(1)],
        }])
    };
    let cases = [
        (
            TxParams::Eip2930 {
                gas_price: 3,
                access_list: access_list(),
            },
            TxParams::Eip2930 {
                gas_price: 3,
                access_list: Default::default(),
            },
        ),
        (
            TxParams::Eip1559 {
                max_fee_per_gas: 3,
                max_priority_fee_per_gas: 2,
                access_list: access_list(),
            },
            TxParams::Eip1559 {
                max_fee_per_gas: 3,
                max_priority_fee_per_gas: 2,
                access_list: Default::default(),
            },
        ),
    ];
    for (with, without) in cases {
        let prepared = prepare(intent(with)).unwrap();
        assert_eq!(
            decode_unsigned(&encode_unsigned(&prepared.tx)).unwrap(),
            prepared
        );
        let bare = prepare(intent(without)).unwrap();
        assert_ne!(prepared.signing_hash, bare.signing_hash);
    }
}

/// `rlp([nonce, gas_price, gas_limit, to, value, data, tail…])`, for shapes
/// `encode_unsigned` can never produce.
fn legacy_preimage(tail: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    for n in [0u64, 3, 21_000] {
        n.encode(&mut body);
    }
    Address::repeat_byte(0x11).encode(&mut body);
    1u64.encode(&mut body);
    Bytes::new().encode(&mut body);
    for n in tail {
        n.encode(&mut body);
    }
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    out
}

#[test]
fn legacy_preimage_tail_is_strict() {
    let ok = decode_unsigned(&legacy_preimage(&[1, 0, 0])).unwrap();
    assert_eq!(ok.tx.chain_id(), Some(1));

    // Pre-EIP-155: parses, so that validation can name the real problem.
    let unprotected = decode_unsigned(&legacy_preimage(&[])).unwrap();
    assert!(matches!(
        validate_unsigned(&unprotected.tx),
        Err(PrepareError::MissingChainId)
    ));

    for bad in [&[1][..], &[1, 0], &[1, 7, 0], &[1, 0, 7], &[1, 0, 0, 0]] {
        assert!(
            matches!(
                decode_unsigned(&legacy_preimage(bad)),
                Err(DecodeError::Rlp(_))
            ),
            "tail {bad:?} must be refused"
        );
    }
    let raw = legacy_preimage(&[1, 0, 0]);
    assert!(matches!(
        decode_unsigned(&raw[..raw.len() - 1]),
        Err(DecodeError::Rlp(_))
    ));
}

#[test]
fn decode_signed_is_as_strict_as_decode_unsigned() {
    assert!(matches!(decode_signed(&[]), Err(DecodeError::Empty)));
    for intent in all_type_intents() {
        let signer = fixed_signer();
        let prepared = prepare(intent).unwrap();
        let unsigned = encode_unsigned(&prepared.tx);
        let (r, s, v) = sign(&prepared, &signer);
        let raw = finalize(prepared, r, s, v, signer.address())
            .unwrap()
            .raw
            .to_vec();

        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(matches!(
            decode_signed(&trailing),
            Err(DecodeError::TrailingBytes)
        ));
        assert!(matches!(
            decode_signed(&raw[..raw.len() - 1]),
            Err(DecodeError::Rlp(_))
        ));
        assert!(decode_signed(&unsigned).is_err(), "no signature to recover");
    }
    let mut blob = vec![0x03];
    blob.extend(legacy_preimage(&[1, 0, 0]));
    assert!(matches!(
        decode_signed(&blob),
        Err(DecodeError::UnsupportedType(3))
    ));
}

#[test]
fn finalize_rejects_an_unrecoverable_signature() {
    let prepared = prepare(base_intent()).unwrap();
    assert!(matches!(
        finalize(prepared, U256::ZERO, U256::ZERO, false, Address::ZERO),
        Err(FinalizeError::Recovery)
    ));
}

#[test]
fn network_finalize_demands_exactly_one_matching_signature() {
    let signer = fixed_signer();
    let prepared = prepare(base_intent()).unwrap();
    let (r, s, y_parity) = sign(&prepared, &signer);
    let sig = EcdsaParts { r, s, y_parity };
    let pubkey = |signer: &PrivateKeySigner| {
        let point = signer.credential().verifying_key().to_encoded_point(true);
        PubkeySec1::from_slice(point.as_bytes()).unwrap()
    };
    let owner = pubkey(&signer);

    for sigs in [&[][..], &[sig, sig]] {
        assert!(matches!(
            Ethereum::finalize(prepared.tx.clone(), sigs, &owner),
            Err(TxError::Finalize(_))
        ));
    }
    let other = pubkey(&PrivateKeySigner::from_bytes(&B256::repeat_byte(2)).unwrap());
    assert!(matches!(
        Ethereum::finalize(prepared.tx.clone(), &[sig], &other),
        Err(TxError::Finalize(_))
    ));
    Ethereum::finalize(prepared.tx, &[sig], &owner).unwrap();
}

#[test]
fn address_derivation_known_answer_and_off_curve_key() {
    // Private key 1: the generator point, a well-known address.
    let generator: PubkeySec1 =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .parse()
            .unwrap();
    assert_eq!(
        Ethereum::derive_address(&generator).unwrap(),
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    );
    // Well-formed bytes, but no curve point has x = 0.
    let mut off_curve = [0u8; 33];
    off_curve[0] = 0x02;
    let off_curve = PubkeySec1::from_slice(&off_curve).unwrap();
    assert!(matches!(
        Ethereum::derive_address(&off_curve),
        Err(TxError::Pubkey(_))
    ));
}

/// The policy's fee ceiling is only as good as this number, so it must be the
/// worst case for every type, with no overflow at the extremes.
#[test]
fn max_fee_is_gas_limit_times_the_highest_price() {
    for (params, price) in [
        (TxParams::Legacy { gas_price: 7 }, 7),
        (
            TxParams::Eip2930 {
                gas_price: 7,
                access_list: Default::default(),
            },
            7,
        ),
        (
            TxParams::Eip1559 {
                max_fee_per_gas: u128::MAX,
                max_priority_fee_per_gas: 1,
                access_list: Default::default(),
            },
            u128::MAX,
        ),
    ] {
        let mut intent = intent(params);
        intent.gas_limit = u64::MAX;
        let tx = prepare(intent).unwrap().tx;
        let expected = U256::from(u64::MAX) * U256::from(price);
        let sovra_network::TxView::Ethereum(view) = Ethereum::policy_view(&tx);
        assert_eq!(view.max_fee, expected);
    }
}
