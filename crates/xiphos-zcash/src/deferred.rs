//! **Experiment, not part of the draft.** A different order for the steps of hybrid note
//! decryption, with the same final answer.
//!
//! # What the draft specifies
//!
//! The closure that Xiphos runs on the provisional key performs authenticated decryption
//! *and* every note check (F:352-371): lead byte, ephemeral key, note commitment. Xiphos then
//! validates its ciphertext by re-encryption. Until that validation, whether the closure
//! succeeded has to stay hidden (X:264-277, F:347-350), so all of those checks would have to
//! be constant-time. FINDINGS F-05 and F-06 measure what that means with the existing code.
//!
//! # What this module does instead
//!
//! 1. **Closure:** KDF, authenticated decryption, and reading the diversifier out of the
//!    plaintext. Nothing else. The authenticated decryption does not branch on the tag: the
//!    tag is compared with `subtle`, the keystream is applied in every case, and the
//!    plaintext is released by selection ([`sym_decrypt_select`]).
//! 2. **Xiphos** validates the ciphertext by re-encryption for that diversifier, as drafted.
//! 3. **Only if Xiphos accepted:** the note checks of F:354-370, with the existing `orchard`
//!    code and its early exits.
//!
//! The answer is the same as [`HybridIvk::try_decrypt`] gives: a note is returned exactly
//! when authenticated decryption succeeds, Xiphos accepts, and every note check passes. The
//! tests compare the two on every scenario and every note vector.
//!
//! # What is different, and what is not known
//!
//! A failed authenticated decryption, and a successful one followed by a failed
//! re-encryption, now do the same work. That is the case the draft's requirement exists to
//! hide (FINDINGS F-02), and here it is hidden without any dummy note commitment.
//!
//! What becomes visible instead is a failed note check *after Xiphos accepted*. Xiphos
//! accepts only a ciphertext that is the honest encapsulation of its message to the
//! recipient's key for the diversifier in the note, so that case needs an honestly made
//! `ct^X` and a note plaintext that is nevertheless invalid. Whoever made it chose both.
//!
//! **Whether that is all an observer learns has not been analysed.** This module is here so
//! that the question can be asked with measurements attached, not as a proposal that it is
//! safe.

use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};
use orchard::note_encryption::IronwoodDomain;
use poly1305::{
    Poly1305,
    universal_hash::{KeyInit, UniversalHash},
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use xiphos::ClosureOutput;
use xiphos::params::DIVERSIFIER_SIZE;
use zcash_note_encryption::{Domain, EphemeralKeyBytes};
use zeroize::Zeroizing;

use crate::kdf::{ka_agree_ivk, kdf_x_orchard};
use crate::keys::HybridIvk;
use crate::note_encryption::{
    DecryptedNote, HybridOutput, NOTE_PLAINTEXT_SIZE, TAG_SIZE, check_plaintext,
};

/// `Sym.Decrypt` (ChaCha20-Poly1305 with an all-zero nonce and no associated data, the AEAD
/// of Zcash note encryption) without a branch on whether the tag verifies.
///
/// Returns whether the tag was valid and the plaintext. When the tag is not valid the
/// returned bytes are all zero: the keystream is applied either way, and the result is
/// chosen by a constant-time selection.
///
/// The `chacha20poly1305` crate verifies first and decrypts only on success, which is the
/// right behaviour for an AEAD and a branch on a secret in the setting of the draft. This
/// function is built from the same two primitives, in the same versions, and the tests check
/// it against that crate.
pub fn sym_decrypt_select<const N: usize>(
    key: &[u8; 32],
    ciphertext: &[u8; N],
    tag: &[u8; TAG_SIZE],
) -> (Choice, Zeroizing<[u8; N]>) {
    let mut cipher = ChaCha20::new(key.into(), &[0u8; 12].into());

    // The one-time Poly1305 key is the first 32 bytes of keystream block 0; the message is
    // encrypted from block 1.
    let mut mac_key = Zeroizing::new([0u8; 32]);
    cipher.apply_keystream(&mut mac_key[..]);
    let mut mac = Poly1305::new((&*mac_key).into());
    cipher.seek(64u64);

    // No associated data. The ciphertext is padded to a multiple of 16 bytes, followed by
    // the two lengths as 64-bit little-endian integers.
    mac.update_padded(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[8..].copy_from_slice(&(N as u64).to_le_bytes());
    mac.update(&[lengths.into()]);
    let expected = mac.finalize();
    let ok = expected.as_slice().ct_eq(tag);

    let mut plaintext = Zeroizing::new(*ciphertext);
    cipher.apply_keystream(&mut plaintext[..]);
    for byte in plaintext.iter_mut() {
        *byte = u8::conditional_select(&0, byte, ok);
    }
    (ok, plaintext)
}

/// A note plaintext whose authenticated decryption succeeded and whose `ct^X` Xiphos
/// accepted. The note checks of F:354-370 have **not** been applied to it yet.
pub struct AcceptedPlaintext(Zeroizing<[u8; NOTE_PLAINTEXT_SIZE]>);

impl AcceptedPlaintext {
    /// The note checks of F:354-370: lead byte, `pk_d`, ephemeral key and note commitment.
    /// Not constant-time; by this point it does not need to hide whether the closure
    /// succeeded, because Xiphos has already accepted.
    pub fn check_note(&self, ivk: &HybridIvk, output: &HybridOutput) -> Option<DecryptedNote> {
        let domain = output.domain()?;
        check_plaintext(output, &domain, &self.0, |domain, compact| {
            domain.parse_note_plaintext_without_memo_ivk(&ivk.prepared_ivk_c, compact)
        })
    }

    /// The plaintext bytes. For the constant-time harness, which marks them secret again
    /// before running [`AcceptedPlaintext::check_note`].
    #[doc(hidden)]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; NOTE_PLAINTEXT_SIZE] {
        &mut self.0
    }
}

impl HybridIvk {
    /// Steps 1 and 2 of the experimental order: the closure (KDF, selecting authenticated
    /// decryption, diversifier) and Xiphos's validation of `ct^X`.
    ///
    /// The outer `Option` is `None` only for outputs that are invalid on public data alone
    /// (an `ephemeralKey`, `nf_old` or `cmx` that does not decode). The inner [`CtOption`]
    /// is the single point at which the outcome of the trial is released: nothing before it
    /// branches on a secret (checked by `make ct`).
    pub fn decap_note(&self, output: &HybridOutput) -> Option<CtOption<AcceptedPlaintext>> {
        IronwoodDomain::epk(&EphemeralKeyBytes(output.ephemeral_key))?;
        output.domain()?;
        let shared_secret = ka_agree_ivk(&self.ivk_c_scalar, &output.ephemeral_key)?;

        let ciphertext: &[u8; NOTE_PLAINTEXT_SIZE] = output.enc_ciphertext[..NOTE_PLAINTEXT_SIZE]
            .try_into()
            .expect("564 bytes");
        let tag: &[u8; TAG_SIZE] = output.enc_ciphertext[NOTE_PLAINTEXT_SIZE..]
            .try_into()
            .expect("16 bytes");

        Some(
            self.sk_x
                .decap::<DIVERSIFIER_SIZE, AcceptedPlaintext>(&output.ct_x, |ss_x| {
                    let k_enc =
                        Zeroizing::new(kdf_x_orchard(&shared_secret, &output.ephemeral_key, ss_x));
                    let (ok, plaintext) = sym_decrypt_select(&k_enc, ciphertext, tag);
                    // The diversifier is bytes 1..12 of the note plaintext (F:354). If the tag
                    // was not valid these are zero and Xiphos ignores them.
                    let diversifier: [u8; DIVERSIFIER_SIZE] = plaintext[1..1 + DIVERSIFIER_SIZE]
                        .try_into()
                        .expect("11 bytes");
                    ClosureOutput {
                        ok,
                        diversifier,
                        value: AcceptedPlaintext(plaintext),
                    }
                }),
        )
    }

    /// Hybrid note decryption in the experimental order. Returns what
    /// [`HybridIvk::try_decrypt`] returns.
    pub fn try_decrypt_deferred(&self, output: &HybridOutput) -> Option<DecryptedNote> {
        let accepted: Option<AcceptedPlaintext> = self.decap_note(output)?.into();
        accepted?.check_note(self, output)
    }
}
