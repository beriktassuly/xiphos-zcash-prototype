//! Conventional Ironwood note decryption, written with this crate's own classical code.
//!
//! **This is not a new scheme and adds nothing to the draft.** It is the pool's ordinary
//! trial decryption — key agreement, the ordinary KDF, authenticated decryption, note checks —
//! built from exactly the pieces the hybrid decryption in this crate uses: the same
//! ephemeral-key check, the same key agreement ([`crate::kdf`]), the same AEAD call and the
//! same note checks. Only the KDF differs, and there is no Xiphos.
//!
//! It exists for the benchmark. `orchard` and `zcash_note_encryption` implement the same
//! operation with different code (a precomputed table for the ephemeral key and a windowed
//! multiplication), so comparing a hybrid trial of this crate with *their* conventional trial
//! mixes two effects: what the draft adds, and how the two code bases differ. Comparing with
//! this function isolates the first. The tests check that it accepts and rejects exactly
//! what `zcash_note_encryption` does.

use blake2b_simd::Params;
use orchard::note_encryption::IronwoodDomain;
use zcash_note_encryption::{Domain, EphemeralKeyBytes};
use zeroize::Zeroizing;

use crate::kdf::ka_agree_ivk;
use crate::keys::HybridIvk;
use crate::note_encryption::{DecryptedNote, HybridOutput, open_and_check};

/// The pool's ordinary KDF: BLAKE2b-256 with personalization `Zcash_OrchardKDF` over the
/// encoded shared secret and `ephemeralKey` (protocol specification, Orchard key agreement
/// and KDF). The hybrid KDF replaces it (F:264-266).
pub fn kdf_orchard(enc32_shared_secret: &[u8; 32], ephemeral_key: &[u8; 32]) -> [u8; 32] {
    let hash = Params::new()
        .hash_length(32)
        .personal(b"Zcash_OrchardKDF")
        .to_state()
        .update(enc32_shared_secret)
        .update(ephemeral_key)
        .finalize();
    hash.as_bytes().try_into().expect("32-byte output")
}

impl HybridIvk {
    /// Conventional Ironwood trial decryption of `output` with the classical half of this
    /// key: `output.enc_ciphertext` is read as a conventionally encrypted note, and
    /// `output.ct_x` is ignored.
    pub fn try_decrypt_conventional(&self, output: &HybridOutput) -> Option<DecryptedNote> {
        IronwoodDomain::epk(&EphemeralKeyBytes(output.ephemeral_key))?;
        let domain = output.domain()?;
        let shared_secret = ka_agree_ivk(&self.ivk_c_scalar, &output.ephemeral_key)?;
        let k_enc = Zeroizing::new(kdf_orchard(&shared_secret, &output.ephemeral_key));
        open_and_check(output, &domain, &k_enc, |domain, compact| {
            domain.parse_note_plaintext_without_memo_ivk(&self.prepared_ivk_c, compact)
        })
    }

    /// The classical shared secret for `ephemeral_key`, as this crate computes it during a
    /// trial. For the benchmark, which times this step on its own.
    #[doc(hidden)]
    pub fn bench_key_agreement(&self, ephemeral_key: &[u8; 32]) -> Option<[u8; 32]> {
        ka_agree_ivk(&self.ivk_c_scalar, ephemeral_key).map(|s| *s)
    }
}
