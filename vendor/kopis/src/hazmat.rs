//! Internal PKE building blocks of Kopis, exported for the Xiphos prototype.
//!
//! **This file is not part of upstream `kopis-rs`.** It is added by
//! `patches/kopis/0001-hazmat.patch` in the `xiphos-zcash-prototype` repository and is compiled
//! only with the `hazmat` feature. It adds no arithmetic of its own: every function is a thin
//! wrapper around code that already exists in `pke.rs`, `sample.rs` and `arithmetic/`.
//!
//! Upstream's Lean proofs and constant-time checks cover the Kopis KEM as upstream ships it.
//! They do not cover this module or anything built with it. Misusing these functions (for
//! example encrypting twice with the same randomness, or publishing a key derived from a
//! non-uniform matrix seed) voids every security property of Kopis.

use super::{PkePublicKey, PkeSecretKey, compress_to_r10};
use crate::{
    arithmetic::NttMatrix,
    sample::{gen_matrix_from_seed, gen_secret_from_seed},
};

use zeroize::Zeroizing;

pub use super::ciphertext_len;

/// Module rank `ℓ` of Kopis-768.
pub const KOPIS768_L: usize = crate::consts::KOPIS768_L;
/// Secret-distribution parameter `μ` of Kopis-768.
pub const KOPIS768_MU: usize = crate::consts::KOPIS768_MU;
/// Ciphertext compression parameter `t` of Kopis-768.
pub const KOPIS768_T: usize = crate::consts::KOPIS768_T;

/// The secret vector `s` of the Kopis PKE, in the crate's internal (NTT) form. Zeroized on drop.
pub struct SecretVector<const L: usize>(PkeSecretKey<L>);

/// A Kopis PKE public key `(b, matrix_seed)` with its matrix expanded.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey<const L: usize>(PkePublicKey<L>);

/// `GenSecret(secret_seed)` of the Kopis specification.
pub fn gen_secret<const L: usize, const MU: usize>(secret_seed: &[u8; 32]) -> SecretVector<L> {
    let vec_s = Zeroizing::new(gen_secret_from_seed::<L, MU>(secret_seed));
    SecretVector(PkeSecretKey(NttMatrix::from_secret_matrix(&vec_s)))
}

/// Computes the public key for secret vector `s` under the matrix `GenMat(matrix_seed)`:
///
/// ```text
/// let mat_A = GenMat(matrix_seed)
/// let vec_b = CompressToR10(transpose(mat_A) * vec_s)
/// let pk    = serialize_vec(10, vec_b) || matrix_seed
/// ```
///
/// These are the last steps of `ExpandSecretKey` in the Kopis specification, with the matrix
/// seed supplied by the caller instead of being derived from the secret key.
// `needless_range_loop`: kept in the style of `expand_secret_key`, which this mirrors.
#[allow(clippy::needless_range_loop)]
pub fn derive_public_key<const L: usize>(
    s: &SecretVector<L>,
    matrix_seed: &[u8; 32],
) -> PublicKey<L> {
    let mat_a = gen_matrix_from_seed::<L>(matrix_seed);
    let mat_a_ntt = NttMatrix::from_uniform_matrix(&mat_a);
    let vec_b = compress_to_r10(mat_a_ntt.mul_transpose(&s.0.0));
    let vec_b_ntt = NttMatrix::from_uniform_matrix(&vec_b);

    let mut vec_bytes = [[0u8; super::PK_VEC_ELEM_BYTES]; L];
    for i in 0..L {
        vec_b.0[i][0].serialize::<10>(&mut vec_bytes[i]);
    }

    PublicKey(PkePublicKey {
        matrix_seed: *matrix_seed,
        mat_a_ntt,
        vec_bytes,
        vec_ntt: vec_b_ntt,
    })
}

impl<const L: usize> PublicKey<L> {
    /// Length in bytes of a serialized public key.
    pub const SERIALIZED_LEN: usize = PkePublicKey::<L>::SERIALIZED_LEN;

    /// Deserializes a public key. `bytes` MUST have length [`Self::SERIALIZED_LEN`]. Every byte
    /// string of that length is a valid encoding.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(PkePublicKey::from_bytes(bytes))
    }

    /// Serializes the public key. `out` MUST have length [`Self::SERIALIZED_LEN`].
    pub fn serialize(&self, out: &mut [u8]) {
        self.0.serialize(out);
    }

    /// `TurboSHAKE256(pk, 32, DOMSEP_PKHASH)`.
    pub fn hash(&self) -> [u8; 32] {
        self.0.hash()
    }
}

/// `PkeEncrypt(randomness, pk, msg)` of the Kopis specification. `out` MUST have length
/// `ciphertext_len::<L, T>()`.
pub fn encrypt<const L: usize, const MU: usize, const T: usize>(
    randomness: &[u8; 32],
    pk: &PublicKey<L>,
    msg: &[u8; 32],
    out: &mut [u8],
) {
    super::encrypt_deterministic::<L, MU, T>(randomness, &pk.0, msg, out);
}

/// `PkeDecrypt` of the Kopis specification, for an already expanded secret vector. `ct` MUST
/// have length `ciphertext_len::<L, T>()`.
pub fn decrypt<const L: usize, const T: usize>(s: &SecretVector<L>, ct: &[u8]) -> [u8; 32] {
    super::decrypt::<L, T>(&s.0, ct)
}
