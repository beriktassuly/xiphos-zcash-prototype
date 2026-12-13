//! The hybrid Orchard KDF and the key agreement that feeds it.

use blake2b_simd::Params;
use ff::{Field, PrimeField};
use group::{Curve, CurveAffine, GroupEncoding};
use pasta_curves::{arithmetic::CurveAffine as _, pallas};
use zeroize::Zeroizing;

/// Personalization of `KDF^XOrchard` (F:281).
const KDF_X_ORCHARD_PERSONALIZATION: &[u8; 16] = b"ZcashXOrchardKDF";

/// `KDF^XOrchard(sharedSecret, ephemeralKey, ss^X)` (F:277-291).
///
/// `enc32_shared_secret` is "the first 32 bytes of the corresponding pool's ordinary KDF
/// input" (F:260-261), which for Orchard is the encoding of the shared point. `ephemeral_key`
/// is the field as it appears in the output, not a re-encoding (F:290-291).
pub fn kdf_x_orchard(
    enc32_shared_secret: &[u8; 32],
    ephemeral_key: &[u8; 32],
    ss_x: &[u8; 32],
) -> [u8; 32] {
    let hash = Params::new()
        .hash_length(32)
        .personal(KDF_X_ORCHARD_PERSONALIZATION)
        .to_state()
        .update(enc32_shared_secret)
        .update(ephemeral_key)
        .update(ss_x)
        .finalize();
    hash.as_bytes().try_into().expect("32-byte output")
}

/// `repr_P([sk] P)`: Orchard key agreement on encoded inputs, returning the encoded shared
/// point. `None` if either encoding is not canonical or the result is the identity.
///
/// `orchard` performs the same computation but does not expose the result as bytes; the tests
/// check this function against it. Used on the sender's side and for outgoing recovery, where
/// both inputs come from an encoding that has to be validated.
pub(crate) fn ka_agree(scalar: &[u8; 32], point: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let sk: pallas::Scalar = Option::from(pallas::Scalar::from_repr(*scalar))?;
    let p: pallas::Affine = Option::from(pallas::Affine::from_bytes(point))?;
    let shared = (pallas::Point::from(p) * sk).to_affine();
    if bool::from(shared.is_identity()) {
        return None;
    }
    Some(Zeroizing::new(shared.to_bytes()))
}

/// The recipient's side of the key agreement: `repr_P([ivk] epk)` for a scalar that was
/// validated when the key was imported and an ephemeral key that the caller has already
/// checked to be a non-identity point. With those two facts the result cannot be the
/// identity, so nothing here needs to branch on a value derived from the secret key. (The
/// point encoding inside `pasta_curves` still tests for the identity.)
///
/// `None` only if `epk` is not the encoding of a point, which is public.
pub(crate) fn ka_agree_ivk(ivk: &pallas::Scalar, epk: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let p: pallas::Affine = Option::from(pallas::Affine::from_bytes(epk))?;
    Some(Zeroizing::new(encode_point(
        &(pallas::Point::from(p) * ivk).to_affine(),
    )))
}

/// `repr_P` of a point: the encoding `pasta_curves` produces with `to_bytes`, computed
/// without its test for the identity, which is a branch on the point (and so, here, on a
/// value derived from the secret key).
///
/// For the identity this returns 32 zero bytes, as `to_bytes` does: its coordinates are
/// unavailable and are replaced by zero through a constant-time selection.
pub(crate) fn encode_point(point: &pallas::Affine) -> [u8; 32] {
    let coordinates = point.coordinates();
    let x = coordinates.map(|c| *c.x()).unwrap_or(pallas::Base::zero());
    let y = coordinates.map(|c| *c.y()).unwrap_or(pallas::Base::zero());
    let mut bytes = x.to_repr();
    bytes[31] |= y.is_odd().unwrap_u8() << 7;
    bytes
}

/// The scalar an Orchard incoming viewing key acts as in key agreement, from the second half
/// of its raw encoding. `None` if it is not canonical or is zero.
pub(crate) fn ivk_scalar(raw_ivk: &[u8; 64]) -> Option<pallas::Scalar> {
    let repr: [u8; 32] = raw_ivk[32..].try_into().expect("32 bytes");
    let scalar: pallas::Scalar = Option::from(pallas::Scalar::from_repr(repr))?;
    if bool::from(scalar.is_zero()) {
        return None;
    }
    Some(scalar)
}

#[cfg(test)]
mod tests {
    //! `ka_agree` duplicates a computation that `orchard` keeps private. These tests tie it
    //! to `orchard` through a conventional Ironwood ciphertext: if the shared secret computed
    //! here were not the one `orchard` computes, the conventional key would not open it.

    use super::*;
    use crate::note_encryption::{sender_values, sym_decrypt};
    use orchard::{
        Note,
        keys::{FullViewingKey, Scope, SpendingKey},
        note::{NoteVersion, RandomSeed, Rho},
        note_encryption::IronwoodDomain,
        value::NoteValue,
    };
    use zcash_note_encryption::{Domain, NoteEncryption};

    /// The pool's ordinary KDF (protocol specification, Orchard key agreement and KDF):
    /// BLAKE2b-256 over the encoded shared secret and `ephemeralKey`.
    fn kdf_orchard(enc32_shared_secret: &[u8; 32], ephemeral_key: &[u8; 32]) -> [u8; 32] {
        Params::new()
            .hash_length(32)
            .personal(b"Zcash_OrchardKDF")
            .to_state()
            .update(enc32_shared_secret)
            .update(ephemeral_key)
            .finalize()
            .as_bytes()
            .try_into()
            .unwrap()
    }

    #[test]
    fn key_agreement_matches_orchard_on_both_sides() {
        for n in [3u8, 7, 9] {
            let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([n; 32])).unwrap();
            let fvk = FullViewingKey::from(&sk);
            let ivk = fvk.to_ivk(Scope::External);
            let address = fvk.address_at(u32::from(n), Scope::External);
            let rho = Option::<Rho>::from(Rho::from_bytes(&[n; 32].map(|b| b & 0x3f))).unwrap();
            let rseed =
                Option::<RandomSeed>::from(RandomSeed::from_bytes([n ^ 0x55; 32], &rho)).unwrap();
            let note = Option::<Note>::from(Note::from_parts(
                address,
                NoteValue::from_raw(1),
                rho,
                rseed,
                NoteVersion::V3,
            ))
            .unwrap();
            let memo = [n; 512];

            // A conventional Ironwood ciphertext, made entirely by orchard.
            let conventional =
                NoteEncryption::<IronwoodDomain>::new(None, note, memo).encrypt_note_plaintext();
            let expected_plaintext = IronwoodDomain::note_plaintext_bytes(&note, &memo).0;

            // Sender side: esk and pk_d.
            let (ephemeral_key, op) = sender_values(&note);
            let sender_secret =
                ka_agree(op[32..].try_into().unwrap(), op[..32].try_into().unwrap()).unwrap();

            // Recipient side: ivk and epk.
            let recipient_secret =
                ka_agree(ivk.to_bytes()[32..].try_into().unwrap(), &ephemeral_key).unwrap();
            assert_eq!(*sender_secret, *recipient_secret, "account {n}");
            let prepared_secret =
                ka_agree_ivk(&ivk_scalar(&ivk.to_bytes()).unwrap(), &ephemeral_key).unwrap();
            assert_eq!(*sender_secret, *prepared_secret, "account {n}");

            let key = kdf_orchard(&recipient_secret, &ephemeral_key);
            let mut plaintext = [0u8; 564];
            plaintext.copy_from_slice(&conventional.0[..564]);
            let tag: [u8; 16] = conventional.0[564..].try_into().unwrap();
            assert!(sym_decrypt(&key, &mut plaintext, &tag), "account {n}");
            assert_eq!(plaintext, expected_plaintext, "account {n}");
        }
    }

    /// The branch-free encoding is the encoding of `pasta_curves`, on points of every kind
    /// that can reach it and on the identity.
    #[test]
    fn point_encoding_matches_pasta_curves() {
        use group::Group;
        let mut p = pallas::Point::generator();
        for i in 0..64u64 {
            let affine = p.to_affine();
            assert_eq!(encode_point(&affine), affine.to_bytes(), "multiple {i}");
            p = p.double() + pallas::Point::generator() * pallas::Scalar::from(i + 3);
        }
        let identity = pallas::Point::identity().to_affine();
        assert_eq!(encode_point(&identity), identity.to_bytes());
        assert_eq!(encode_point(&identity), [0u8; 32]);
    }

    #[test]
    fn key_agreement_rejects_bad_encodings() {
        let one = {
            let mut s = [0u8; 32];
            s[0] = 1;
            s
        };
        // Not a canonical scalar.
        assert!(ka_agree(&[0xff; 32], &one).is_none());
        // Not the encoding of a point.
        assert!(ka_agree(&one, &[0xff; 32]).is_none());
        // The identity.
        assert!(ka_agree(&one, &[0u8; 32]).is_none());
    }

    #[test]
    fn hybrid_kdf_is_the_drafted_hash() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut input = [0u8; 96];
        input[..32].copy_from_slice(&a);
        input[32..64].copy_from_slice(&b);
        input[64..].copy_from_slice(&c);
        let expected = Params::new()
            .hash_length(32)
            .personal(b"ZcashXOrchardKDF")
            .hash(&input);
        assert_eq!(kdf_x_orchard(&a, &b, &c).as_slice(), expected.as_bytes());
        // Each of the three inputs matters, and so does their order.
        assert_ne!(kdf_x_orchard(&a, &b, &c), kdf_x_orchard(&b, &a, &c));
        assert_ne!(kdf_x_orchard(&a, &b, &c), kdf_x_orchard(&a, &b, &[4u8; 32]));
        // The pool's ordinary KDF gives a different key for the same classical inputs.
        assert_ne!(kdf_x_orchard(&a, &b, &c), kdf_orchard(&a, &b));
    }
}
