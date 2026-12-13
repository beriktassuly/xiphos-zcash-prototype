//! `ivk^X`, the hybrid IVK encoding and the hybrid receiver (F:160-229).

mod common;

use blake2b_simd::Params;
use common::fvk;
use orchard::keys::{FullViewingKey, Scope};
use xiphos_zcash::{
    HYBRID_ORCHARD_IVK_SIZE, HYBRID_ORCHARD_RECEIVER_SIZE, HybridIvk, HybridReceiver,
    PROTOCOL_ID_ORCHARD, PROTOCOL_ID_SAPLING, ReceiverError, derive_ivk_x, internal_fvk_bytes,
};

/// F:167-178, written out independently of the implementation: a 99-byte input under a
/// 16-byte personalization.
#[test]
fn ivk_x_is_the_drafted_hash() {
    let raw_fvk = fvk(7).to_bytes();

    let mut input = Vec::new();
    input.push(0x01); // derivation version
    input.push(0x02); // Orchard
    input.push(0x00); // external scope
    input.extend_from_slice(&raw_fvk);
    assert_eq!(input.len(), 99);
    let expected = Params::new()
        .hash_length(32)
        .personal(b"Zcash_XiphosIVK1")
        .hash(&input);

    assert_eq!(
        derive_ivk_x(PROTOCOL_ID_ORCHARD, 0x00, &raw_fvk).as_slice(),
        expected.as_bytes()
    );
    assert_eq!(
        HybridIvk::from_fvk(&fvk(7), Scope::External)
            .ivk_x()
            .as_slice(),
        expected.as_bytes()
    );
}

/// Protocol, scope and key each separate the output (F:191-192).
#[test]
fn ivk_x_is_separated_by_protocol_scope_and_key() {
    let raw = fvk(7).to_bytes();
    let base = derive_ivk_x(PROTOCOL_ID_ORCHARD, 0x00, &raw);
    assert_ne!(base, derive_ivk_x(PROTOCOL_ID_SAPLING, 0x00, &raw));
    assert_ne!(base, derive_ivk_x(PROTOCOL_ID_ORCHARD, 0x01, &raw));
    assert_ne!(
        base,
        derive_ivk_x(PROTOCOL_ID_ORCHARD, 0x00, &fvk(8).to_bytes())
    );
}

/// The internal full viewing key is recomputed here because `orchard` does not export it.
/// Check it against `orchard`: parsed as a full viewing key, its external incoming viewing
/// key and addresses are the internal ones of the original key.
#[test]
fn internal_fvk_encoding_agrees_with_orchard() {
    for n in [1u8, 7, 9, 200] {
        let fvk = fvk(n);
        let internal = FullViewingKey::from_bytes(&internal_fvk_bytes(&fvk))
            .expect("the internal FVK encoding parses");
        assert_eq!(
            internal.to_ivk(Scope::External).to_bytes(),
            fvk.to_ivk(Scope::Internal).to_bytes(),
            "account {n}"
        );
        assert_eq!(
            internal.address_at(3u32, Scope::External),
            fvk.address_at(3u32, Scope::Internal),
            "account {n}"
        );
        // ak and nk are unchanged; only rivk differs.
        assert_eq!(internal_fvk_bytes(&fvk)[..64], fvk.to_bytes()[..64]);
        assert_ne!(internal_fvk_bytes(&fvk)[64..], fvk.to_bytes()[64..]);
    }
}

/// F:178-179: for the internal scope the hash is applied to the internal FVK with scope 0x01.
#[test]
fn internal_scope_uses_the_internal_fvk() {
    let fvk = fvk(7);
    let internal = HybridIvk::from_fvk(&fvk, Scope::Internal);
    assert_eq!(
        *internal.ivk_x(),
        derive_ivk_x(PROTOCOL_ID_ORCHARD, 0x01, &internal_fvk_bytes(&fvk))
    );
    // Not the external FVK with the scope byte flipped.
    assert_ne!(
        *internal.ivk_x(),
        derive_ivk_x(PROTOCOL_ID_ORCHARD, 0x01, &fvk.to_bytes())
    );
    assert_eq!(
        internal.ivk_c().to_bytes(),
        fvk.to_ivk(Scope::Internal).to_bytes()
    );
}

/// F:201-205: 64 bytes of Orchard IVK Encoding, then `ivk^X`.
#[test]
fn hybrid_ivk_encoding() {
    let fvk = fvk(7);
    let ivk = HybridIvk::from_fvk(&fvk, Scope::External);
    let bytes = ivk.to_bytes();
    assert_eq!(bytes.len(), 96);
    assert_eq!(HYBRID_ORCHARD_IVK_SIZE, 96);
    assert_eq!(bytes[..64], fvk.to_ivk(Scope::External).to_bytes());
    assert_eq!(bytes[64..], *ivk.ivk_x());

    let parsed = HybridIvk::from_bytes(&bytes).expect("round trip");
    assert_eq!(parsed.to_bytes(), bytes);
    // F:207-209: receivers derived from the encoding are those derived from the FVK.
    assert_eq!(parsed.receiver_at(5u32), ivk.receiver_at(5u32));

    // An all-zero Orchard ivk is not valid.
    let mut bad = bytes;
    bad[32..64].fill(0);
    assert!(HybridIvk::from_bytes(&bad).is_none());
}

/// F:198-200: 43 bytes of raw payment address, then the 992-byte `pk^X_d`, where
/// `pk^X_d = XiphosSkToPk(ivk^X, d)` for the same `d` (F:189-191).
#[test]
fn receiver_encoding() {
    let fvk = fvk(7);
    let ivk = HybridIvk::from_fvk(&fvk, Scope::External);
    for j in [0u32, 1, 2, 1000] {
        let receiver = ivk.receiver_at(j);
        let address = fvk.address_at(j, Scope::External);
        let bytes = receiver.to_bytes();

        assert_eq!(bytes.len(), 1035);
        assert_eq!(HYBRID_ORCHARD_RECEIVER_SIZE, 1035);
        assert_eq!(bytes[..43], address.to_raw_address_bytes());

        let d = *address.diversifier().as_array();
        let expected_pk_x = xiphos::SecretKey::from_bytes(ivk.ivk_x()).public_key(&d);
        assert_eq!(bytes[43..], expected_pk_x);

        assert_eq!(HybridReceiver::from_bytes(&bytes), Ok(receiver.clone()));
        assert_eq!(ivk.receiver(address.diversifier()), receiver);
    }
}

/// Receivers at different indices share nothing byte-for-byte: neither the classical half
/// nor either part of the Xiphos public key.
#[test]
fn receivers_at_different_indices_differ_everywhere() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let a = ivk.receiver_at(0u32).to_bytes();
    let b = ivk.receiver_at(1u32).to_bytes();
    assert_ne!(a[..11], b[..11]); // d
    assert_ne!(a[11..43], b[11..43]); // pk_d
    assert_ne!(a[43..1003], b[43..1003]); // b_d
    assert_ne!(a[1003..], b[1003..]); // rho_d
}

/// F:211-213: what a consumer must reject, and what it has no way to reject.
#[test]
fn receiver_parsing_rejects_what_it_can() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let good = ivk.receiver_at(0u32).to_bytes();

    assert_eq!(
        HybridReceiver::from_bytes(&good[..1034]),
        Err(ReceiverError::Length)
    );
    let mut long = good.to_vec();
    long.push(0);
    assert_eq!(
        HybridReceiver::from_bytes(&long),
        Err(ReceiverError::Length)
    );
    assert_eq!(HybridReceiver::from_bytes(&[]), Err(ReceiverError::Length));

    // pk_d that is not the encoding of a curve point.
    let mut bad_address = good;
    bad_address[11..43].fill(0xff);
    assert_eq!(
        HybridReceiver::from_bytes(&bad_address),
        Err(ReceiverError::Address)
    );

    // There is no invalid pk^X_d encoding to reject: any 992 bytes parse, including these.
    for fill in [0x00u8, 0xff] {
        let mut any_pk_x = good;
        any_pk_x[43..].fill(fill);
        assert!(
            HybridReceiver::from_bytes(&any_pk_x).is_ok(),
            "fill {fill:#x}"
        );
    }

    // Nor can a consumer tell that the two halves belong to different diversifiers.
    let mut mixed = good;
    mixed[43..].copy_from_slice(&ivk.receiver_at(1u32).to_bytes()[43..]);
    assert!(HybridReceiver::from_bytes(&mixed).is_ok());
}
