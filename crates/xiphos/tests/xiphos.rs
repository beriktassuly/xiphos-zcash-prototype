//! Properties of Xiphos-768 that the draft states or implies, on deterministic inputs.
//!
//! `X:NNN` is line NNN of `zips/draft-str4d-xiphos.md` at `xiphos::SPEC_COMMIT`.

use kopis::kem_traits::{EncapsulationKey, TryKeyInit};
use kopis::kopis768::Kopis768;
use turboshake::CTurboShake256;
use turboshake::digest::{ExtendableOutput, Update, XofReader};
use xiphos::params::{CT_SIZE, DIVERSIFIER_SIZE, PK_SIZE};
use xiphos::{DecapsulationError, DecryptionError, SecretKey, encap};

const D: usize = DIVERSIFIER_SIZE;
const ROUNDS: u32 = 64;

/// Deterministic test input.
fn bytes<const N: usize>(label: &str, i: u32) -> [u8; N] {
    let mut hasher = CTurboShake256::<0x1f>::default();
    hasher.update(b"xiphos-zcash-prototype/tests/");
    hasher.update(label.as_bytes());
    hasher.update(&i.to_le_bytes());
    let mut out = [0u8; N];
    hasher.finalize_xof().read(&mut out);
    out
}

/// A closure in the shape the draft gives it: succeeds iff handed `expected`, returning `d`.
fn closure(
    expected: [u8; 32],
    d: [u8; D],
) -> impl FnOnce(&[u8; 32]) -> Result<([u8; D], u32), DecryptionError> {
    move |k| {
        if *k == expected {
            Ok((d, 0xC0FFEE))
        } else {
            Err(DecryptionError)
        }
    }
}

/// X:46-51: one secret key, many diversified public keys, and a ciphertext to any of them
/// decapsulates with that one secret key without knowing the diversifier in advance.
#[test]
fn round_trip_over_many_keys_and_diversifiers() {
    for i in 0..ROUNDS {
        let sk = SecretKey::from_bytes(&bytes("sk", i / 8));
        let d: [u8; D] = bytes("d", i);
        let pk = sk.public_key(&d);
        let (k, ct) = encap(&bytes("m", i), &pk);
        assert_eq!(
            sk.decap_with_result(&ct, closure(k, d)),
            Ok(0xC0FFEE),
            "round {i}"
        );
    }
}

/// Key derivation is a function of `(sk, d)`, and different diversifiers or secret keys give
/// different public keys, different in both halves (the vector `b_d` and the seed `rho_d`).
#[test]
fn public_keys_are_deterministic_and_distinct() {
    let sk = SecretKey::from_bytes(&bytes("sk", 0));
    let other = SecretKey::from_bytes(&bytes("sk", 1));
    let d0: [u8; D] = bytes("d", 0);
    let d1: [u8; D] = bytes("d", 1);

    let pk = sk.public_key(&d0);
    assert_eq!(pk, SecretKey::from_bytes(&bytes("sk", 0)).public_key(&d0));

    for different in [sk.public_key(&d1), other.public_key(&d0)] {
        assert_ne!(pk[..PK_SIZE - 32], different[..PK_SIZE - 32]);
        assert_ne!(pk[PK_SIZE - 32..], different[PK_SIZE - 32..]);
    }
}

/// The construction is defined for any fixed diversifier length (X:150-156), not only the 11
/// bytes of the Zcash integration, and diversifiers of different lengths do not collide here.
#[test]
fn other_diversifier_lengths() {
    let sk = SecretKey::from_bytes(&bytes("sk", 0));
    let d1 = [7u8; 1];
    let d32 = [7u8; 32];
    assert_ne!(sk.public_key(&d1), sk.public_key(&d32));

    let pk = sk.public_key(&d32);
    let (k, ct) = encap(&bytes("m", 0), &pk);
    let out = sk.decap_with_result::<32, ()>(&ct, |seen| {
        if *seen == k {
            Ok((d32, ()))
        } else {
            Err(DecryptionError)
        }
    });
    assert_eq!(out, Ok(()));
}

/// X:385-387: for the same public key and randomness, Kopis and Xiphos produce the same
/// ciphertext and different keys.
#[test]
fn ciphertext_equals_kopis_and_key_does_not() {
    for i in 0..8 {
        let sk = SecretKey::from_bytes(&bytes("sk", i));
        let pk = sk.public_key::<D>(&bytes("d", i));
        let m: [u8; 32] = bytes("m", i);

        let (k, ct) = encap(&m, &pk);

        let kopis_pk = <EncapsulationKey<Kopis768> as TryKeyInit>::new_from_slice(&pk).unwrap();
        let (kopis_ct, kopis_k) = kopis_pk.encapsulate_deterministic(&m);

        assert_eq!(ct.as_slice(), kopis_ct.as_slice());
        assert_ne!(k.as_slice(), kopis_k.as_slice());
    }
}

/// The provisional key is bound to the whole ciphertext (X:399-403): any single flipped bit
/// either changes the key handed to the closure or, if the closure is fooled anyway, is caught
/// by the re-encryption check. Either way decapsulation fails.
#[test]
fn every_single_bit_flip_in_one_ciphertext_is_rejected() {
    let sk = SecretKey::from_bytes(&bytes("sk", 0));
    let d: [u8; D] = bytes("d", 0);
    let (k, ct) = encap(&bytes("m", 0), &sk.public_key(&d));

    // All 8704 single-bit flips are too slow for a debug build; take every 13th bit, which
    // still touches every byte position class of both ciphertext components.
    let mut flips = 0;
    for bit in (0..CT_SIZE * 8).step_by(13) {
        let mut mauled = ct;
        mauled[bit / 8] ^= 1 << (bit % 8);

        // An honest closure: it only knows the sender's key.
        let mut seen = [0u8; 32];
        let out = sk.decap_with_result(&mauled, |key| {
            seen = *key;
            closure(k, d)(key)
        });
        assert_eq!(out, Err(DecapsulationError), "bit {bit}");
        assert_ne!(
            seen, k,
            "bit {bit}: the key must change with the ciphertext"
        );

        // A closure that accepts whatever key it is handed: only re-encryption can reject.
        let out = sk.decap_with_result(&mauled, |_| Ok::<_, DecryptionError>((d, 1u32)));
        assert_eq!(
            out,
            Err(DecapsulationError),
            "bit {bit}, permissive closure"
        );
        flips += 1;
    }
    assert_eq!(flips, 670);
}

/// A closure failure is final even when the ciphertext is a perfectly valid encapsulation
/// (X:446-448), and the closure runs exactly once either way.
#[test]
fn closure_failure_is_final() {
    let sk = SecretKey::from_bytes(&bytes("sk", 0));
    let d: [u8; D] = bytes("d", 0);
    let (_, ct) = encap(&bytes("m", 0), &sk.public_key(&d));

    let mut calls = 0;
    let out = sk.decap_with_result::<D, u32>(&ct, |_| {
        calls += 1;
        Err(DecryptionError)
    });
    assert_eq!(out, Err(DecapsulationError));
    assert_eq!(calls, 1);
}

/// A valid ciphertext for one diversified key is not accepted under another diversifier of the
/// same secret key, nor under the same diversifier of another secret key.
#[test]
fn ciphertext_is_bound_to_the_diversified_key() {
    let sk = SecretKey::from_bytes(&bytes("sk", 0));
    let other = SecretKey::from_bytes(&bytes("sk", 1));
    let d0: [u8; D] = bytes("d", 0);
    let d1: [u8; D] = bytes("d", 1);
    let (k, ct) = encap(&bytes("m", 0), &sk.public_key(&d0));

    assert_eq!(sk.decap_with_result(&ct, closure(k, d0)), Ok(0xC0FFEE));
    assert_eq!(
        sk.decap_with_result(&ct, closure(k, d1)),
        Err(DecapsulationError)
    );
    assert_eq!(
        other.decap_with_result(&ct, |_| Ok::<_, DecryptionError>((d0, 1u32))),
        Err(DecapsulationError)
    );
}
