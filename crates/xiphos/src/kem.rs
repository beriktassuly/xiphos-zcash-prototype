//! Xiphos-768: key derivation, encapsulation and closure-based decapsulation.
//!
//! `X:NNN` is line NNN of `zips/draft-str4d-xiphos.md` at [`crate::SPEC_COMMIT`].

use crate::params::{
    CT_SIZE, DOMSEP_CTHASH, DOMSEP_DIVERSIFY, DOMSEP_FALLBACK, DOMSEP_FO, DOMSEP_KGEXPAND,
    DOMSEP_SHAREDSECRET, PK_SIZE, SK_SIZE,
};

use kopis::hazmat::{self, KOPIS768_L as L, KOPIS768_MU as MU, KOPIS768_T as T};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use turboshake::CTurboShake256;
use turboshake::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

// The sizes the draft states for Xiphos-768 are the Kopis-768 sizes.
const _: () = assert!(hazmat::PublicKey::<L>::SERIALIZED_LEN == PK_SIZE);
const _: () = assert!(hazmat::ciphertext_len::<L, T>() == CT_SIZE);

/// `TurboSHAKE256(a || b, out.len(), DS)`.
fn xof<const DS: u8>(a: &[u8], b: &[u8], out: &mut [u8]) {
    let mut hasher = CTurboShake256::<DS>::default();
    hasher.update(a);
    hasher.update(b);
    hasher.finalize_xof().read(out);
}

/// The enclosing decryption failed. Carries no information, as the draft requires (X:232-233).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecryptionError;

/// Decapsulation failed. A single undifferentiated value (X:232-233): it does not say whether
/// the enclosing decryption or the re-encryption check was the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecapsulationError;

/// What the enclosing decryption reports back to [`SecretKey::decap`].
///
/// The draft types the closure as returning `Result<(d, T), DecryptionError>` (X:239) and then
/// requires that selecting on that result be free of secret-dependent branching (X:270-277).
/// A Rust `Result` cannot be inspected without a branch, so this type carries the success flag
/// as a [`Choice`] next to values that are always present. On failure the closure fills
/// `diversifier` and `value` with dummies of its choosing; they are never released.
pub struct ClosureOutput<const D: usize, V> {
    /// Whether the enclosing decryption succeeded.
    pub ok: Choice,
    /// The diversifier recovered by the enclosing decryption. Ignored unless `ok` is set.
    pub diversifier: [u8; D],
    /// What to release to the caller if, and only if, decapsulation as a whole succeeds.
    pub value: V,
}

/// An expanded Xiphos-768 secret key: `(s, z, mat_seed)` of `XiphosExpandSecretKey` (X:161-167).
///
/// All three parts are secret. In particular `mat_seed`, which plain Kopis publishes as part
/// of its public key, must not be revealed here: whoever knows it can recompute the matrix
/// seed of any diversified key (see `tests/f01_kopis_key_reuse.rs`).
pub struct SecretKey {
    s: hazmat::SecretVector<L>,
    z: Zeroizing<[u8; 32]>,
    mat_seed: Zeroizing<[u8; 32]>,
}

impl SecretKey {
    /// `XiphosExpandSecretKey` (X:161-167).
    pub fn from_bytes(sk: &[u8; SK_SIZE]) -> Self {
        let mut expanded = Zeroizing::new([0u8; 96]);
        xof::<DOMSEP_KGEXPAND>(sk, &[L as u8], &mut *expanded);

        let mut mat_seed = Zeroizing::new([0u8; 32]);
        let mut secret_seed = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        mat_seed.copy_from_slice(&expanded[0..32]);
        secret_seed.copy_from_slice(&expanded[32..64]);
        z.copy_from_slice(&expanded[64..96]);

        Self {
            s: hazmat::gen_secret::<L, MU>(&secret_seed),
            z,
            mat_seed,
        }
    }

    /// `XiphosDerivePublicKey` (X:169-179) without the serialization.
    fn derive<const D: usize>(&self, mat_seed: &[u8; 32], d: &[u8; D]) -> hazmat::PublicKey<L> {
        let mut rho_d = [0u8; 32];
        xof::<DOMSEP_DIVERSIFY>(mat_seed, d, &mut rho_d);
        hazmat::derive_public_key(&self.s, &rho_d)
    }

    /// `XiphosSkToPk` (X:181-184): the public key for diversifier `d`.
    pub fn public_key<const D: usize>(&self, d: &[u8; D]) -> [u8; PK_SIZE] {
        let mut out = [0u8; PK_SIZE];
        self.derive(&self.mat_seed, d).serialize(&mut out);
        out
    }

    /// `XiphosDecap` (X:236-262).
    ///
    /// `decrypt` receives the provisional shared key and runs the enclosing decryption. Its
    /// `value` is returned only if `decrypt` reported success **and** the ciphertext equals the
    /// re-encryption of the recovered message under the public key for the reported diversifier.
    ///
    /// Every step runs regardless of what `decrypt` reports: the fallback matrix seed is always
    /// derived, the public key is always reconstructed and the re-encryption always happens
    /// (X:272-275). The only data-dependent operation on the closure's outcome is the final
    /// conversion of the returned [`CtOption`], which is the single rejection point.
    ///
    /// The draft requires more than this function can enforce: `decrypt` itself must be free of
    /// secret-dependent timing and side effects (X:264-268, X:275-276).
    pub fn decap<const D: usize, V>(
        &self,
        ct: &[u8; CT_SIZE],
        decrypt: impl FnOnce(&[u8; 32]) -> ClosureOutput<D, V>,
    ) -> CtOption<V> {
        // XiphosPkeDecrypt (X:221-229).
        let randomness = Zeroizing::new(hazmat::decrypt::<L, T>(&self.s, ct));

        let mut cth = [0u8; 32];
        xof::<DOMSEP_CTHASH>(ct, &[], &mut cth);
        let mut k = Zeroizing::new([0u8; 32]);
        xof::<DOMSEP_SHAREDSECRET>(&*randomness, &cth, &mut *k);
        let mut dummy_mat_seed = Zeroizing::new([0u8; 32]);
        xof::<DOMSEP_FALLBACK>(&*self.z, &cth, &mut *dummy_mat_seed);

        let inner = decrypt(&k);

        // X:249-251, as constant-time selections.
        let selected_mat_seed = Zeroizing::new(<[u8; 32]>::conditional_select(
            &dummy_mat_seed,
            &self.mat_seed,
            inner.ok,
        ));
        let selected_d = <[u8; D]>::conditional_select(&[0u8; D], &inner.diversifier, inner.ok);

        // X:253-256.
        let pk_d = self.derive(&selected_mat_seed, &selected_d);
        let pkh_d = pk_d.hash();
        let mut b = Zeroizing::new([0u8; 64]);
        xof::<DOMSEP_FO>(&*randomness, &pkh_d, &mut *b);
        let mut rprime = Zeroizing::new([0u8; 32]);
        rprime.copy_from_slice(&b[32..64]);
        let mut cprime = Zeroizing::new([0u8; CT_SIZE]);
        hazmat::encrypt::<L, MU, T>(&rprime, &pk_d, &randomness, &mut *cprime);

        // X:257. `&` on `Choice` evaluates both operands.
        let accept = inner.ok & ct.ct_eq(&*cprime);
        CtOption::new(inner.value, accept)
    }

    /// `XiphosDecap` with the closure signature exactly as the draft types it (X:236-240).
    ///
    /// This is a convenience for tests and test vectors. It inspects the closure's `Result`
    /// with an ordinary branch, which the draft says is not sufficient for an implementation
    /// (X:276-277). Use [`SecretKey::decap`] for anything else.
    pub fn decap_with_result<const D: usize, V: Default>(
        &self,
        ct: &[u8; CT_SIZE],
        decrypt: impl FnOnce(&[u8; 32]) -> Result<([u8; D], V), DecryptionError>,
    ) -> Result<V, DecapsulationError> {
        let out = self.decap(ct, |k| match decrypt(k) {
            Ok((diversifier, value)) => ClosureOutput {
                ok: Choice::from(1),
                diversifier,
                value,
            },
            Err(DecryptionError) => ClosureOutput {
                ok: Choice::from(0),
                diversifier: [0u8; D],
                value: V::default(),
            },
        });
        Option::from(out).ok_or(DecapsulationError)
    }
}

/// `XiphosEncap` (X:194-201). Returns `(k, ct)`.
///
/// `randomness` MUST be sampled uniformly and independently for each encapsulation (X:204).
pub fn encap(randomness: &[u8; 32], pk_d: &[u8; PK_SIZE]) -> ([u8; 32], [u8; CT_SIZE]) {
    let pk = hazmat::PublicKey::<L>::from_bytes(pk_d);
    let pkh_d = pk.hash();

    let mut b = Zeroizing::new([0u8; 64]);
    xof::<DOMSEP_FO>(randomness, &pkh_d, &mut *b);
    let mut r = Zeroizing::new([0u8; 32]);
    r.copy_from_slice(&b[32..64]);

    let mut ct = [0u8; CT_SIZE];
    hazmat::encrypt::<L, MU, T>(&r, &pk, randomness, &mut ct);

    let k = unchecked::shared_key(randomness, &ct);
    (k, ct)
}

/// Pieces of Xiphos that are **not** a KEM on their own.
///
/// They exist so that tests and test vectors can build ciphertexts an honest sender never
/// produces: ones the enclosing decryption accepts but that decapsulation must still reject.
pub mod unchecked {
    use super::*;

    /// Kopis `PkeEncrypt(pke_randomness, pk_d, message)` with caller-chosen encryption
    /// randomness, i.e. without deriving it from the message and the public key (X:196-198).
    pub fn pke_encrypt(
        pke_randomness: &[u8; 32],
        pk_d: &[u8; PK_SIZE],
        message: &[u8; 32],
    ) -> [u8; CT_SIZE] {
        let pk = hazmat::PublicKey::<L>::from_bytes(pk_d);
        let mut ct = [0u8; CT_SIZE];
        hazmat::encrypt::<L, MU, T>(pke_randomness, &pk, message, &mut ct);
        ct
    }

    /// The key derivation of X:199-200 for an arbitrary `(message, ct)` pair:
    /// `TurboSHAKE256(message || TurboSHAKE256(ct, 32, DOMSEP_CTHASH), 32, DOMSEP_SHAREDSECRET)`.
    ///
    /// This is the key decapsulation hands to the closure whenever `ct` decrypts to `message`,
    /// whether or not `ct` is a valid encapsulation.
    pub fn shared_key(message: &[u8; 32], ct: &[u8; CT_SIZE]) -> [u8; 32] {
        let mut cth = [0u8; 32];
        xof::<DOMSEP_CTHASH>(ct, &[], &mut cth);
        let mut k = [0u8; 32];
        xof::<DOMSEP_SHAREDSECRET>(message, &cth, &mut k);
        k
    }
}
