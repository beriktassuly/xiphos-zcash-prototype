//! Hybrid in-band secret distribution for Ironwood notes (F:231-373).

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use orchard::{
    Address, Note,
    keys::OutgoingViewingKey,
    note::{ExtractedNoteCommitment, NoteVersion, Nullifier},
    note_encryption::{CompactAction, IronwoodDomain},
    value::ValueCommitment,
};
use subtle::Choice;
use xiphos::ClosureOutput;
use xiphos::params::{CT_SIZE, DIVERSIFIER_SIZE};
use zcash_note_encryption::{Domain, EphemeralKeyBytes, OutPlaintextBytes};
use zeroize::Zeroizing;

use crate::kdf::{ka_agree, ka_agree_ivk, kdf_x_orchard};
use crate::keys::HybridIvk;
use crate::receiver::HybridReceiver;

/// Length of a memo.
pub const MEMO_SIZE: usize = 512;
/// Length of an Orchard note plaintext: lead byte, diversifier, value, `rseed`, memo.
pub(crate) const NOTE_PLAINTEXT_SIZE: usize = 1 + 11 + 8 + 32 + MEMO_SIZE;
/// Length of the AEAD tag.
pub(crate) const TAG_SIZE: usize = 16;
/// Length of `C^enc`.
pub const ENC_CIPHERTEXT_SIZE: usize = NOTE_PLAINTEXT_SIZE + TAG_SIZE;
/// Length of `C^out` as the draft defines it: `pk_d || esk` and the tag (F:319-320).
pub const OUT_CIPHERTEXT_SIZE: usize = 64 + TAG_SIZE;

const _: () = assert!(ENC_CIPHERTEXT_SIZE == 580);
const _: () = assert!(OUT_CIPHERTEXT_SIZE == 80);

/// `Sym.Encrypt_key(buf)` in place, returning the tag. `Sym` is the pool's AEAD with an
/// all-zero nonce and no associated data, as in `zcash_note_encryption`.
pub(crate) fn sym_encrypt(key: &[u8; 32], buf: &mut [u8]) -> [u8; TAG_SIZE] {
    ChaCha20Poly1305::new(&(*key).into())
        .encrypt_inout_detached(&Nonce::default(), &[], buf.into())
        .expect("the plaintext is far below the AEAD length limit")
        .into()
}

/// `Sym.Decrypt_key(buf, tag)` in place. `false` means `⊥`; `buf` is then not a plaintext.
pub(crate) fn sym_decrypt(key: &[u8; 32], buf: &mut [u8], tag: &[u8; TAG_SIZE]) -> bool {
    ChaCha20Poly1305::new(&(*key).into())
        .decrypt_inout_detached(&Nonce::default(), &[], buf.into(), &(*tag).into())
        .is_ok()
}

/// The part of an output that encryption to the recipient produces: the payment note
/// ciphertext without `C^out`, and `ct^X` (F:322-323).
#[derive(Clone)]
pub struct NoteCiphertext {
    /// `ephemeralKey`.
    pub ephemeral_key: [u8; 32],
    /// `ct^X`, the Xiphos ciphertext.
    pub ct_x: [u8; CT_SIZE],
    /// `C^enc`.
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
}

/// The public fields of one Ironwood action that hybrid note decryption reads.
///
/// This is not a transaction encoding; the draft's encoding places `ct_x` between
/// `ephemeralKey` and `encCiphertext` (F:423-425).
#[derive(Clone)]
pub struct HybridOutput {
    /// `nf^old` of the same action, which is the note's `ρ` (F:357).
    pub nf_old: [u8; 32],
    /// `cv`, the value commitment of the action. Only `PRF^ock` reads it.
    pub cv: [u8; 32],
    /// `cm*`, the extracted note commitment.
    pub cmx: [u8; 32],
    /// `ephemeralKey`.
    pub ephemeral_key: [u8; 32],
    /// `ct^X`.
    pub ct_x: [u8; CT_SIZE],
    /// `C^enc`.
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
    /// `C^out`.
    pub out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
}

impl HybridOutput {
    /// Collects the fields of the action that creates `note`.
    pub fn assemble(
        note: &Note,
        cv: &ValueCommitment,
        ciphertext: NoteCiphertext,
        out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
    ) -> Self {
        Self {
            nf_old: note.rho().to_bytes(),
            cv: cv.to_bytes(),
            cmx: ExtractedNoteCommitment::from(note.commitment()).to_bytes(),
            ephemeral_key: ciphertext.ephemeral_key,
            ct_x: ciphertext.ct_x,
            enc_ciphertext: ciphertext.enc_ciphertext,
            out_ciphertext,
        }
    }

    /// The compact form of a conventional action, as light clients download it today: the
    /// fields of `orchard::note_encryption::CompactAction` — nullifier, `cmx`,
    /// `ephemeralKey` and the first 52 bytes of `encCiphertext` — one after another.
    ///
    /// The draft defines no wire format for compact data; the order here is `orchard`'s.
    /// What this function is for is the *size*, obtained by serializing instead of adding
    /// field lengths by hand.
    pub fn compact_conventional(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.nf_old);
        out.extend_from_slice(&self.cmx);
        out.extend_from_slice(&self.ephemeral_key);
        out.extend_from_slice(&self.enc_ciphertext[..52]);
        out
    }

    /// The compact form of an action of the new bundle variant: "Compact scanning data
    /// contains `ct_x` in addition to the existing commitment, `ephemeralKey`, and 52-byte
    /// `encCiphertext` prefix" (F:441-443), with `ct_x` placed after `ephemeralKey` as in the
    /// compact digest (F:436-438). Every action of that variant carries `ct_x`, hybrid or
    /// not (F:429-431).
    pub fn compact_hybrid(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.nf_old);
        out.extend_from_slice(&self.cmx);
        out.extend_from_slice(&self.ephemeral_key);
        out.extend_from_slice(&self.ct_x);
        out.extend_from_slice(&self.enc_ciphertext[..52]);
        out
    }

    /// The `orchard` note-encryption domain for this action: it fixes `ρ` and accepts only
    /// lead byte `0x03` (F:236-239). `None` if `nf_old` or `cmx` is not a field element.
    pub(crate) fn domain(&self) -> Option<IronwoodDomain> {
        let nf_old = Option::from(Nullifier::from_bytes(&self.nf_old))?;
        let cmx = Option::from(ExtractedNoteCommitment::from_bytes(&self.cmx))?;
        let prefix: [u8; 52] = self.enc_ciphertext[..52].try_into().expect("52 bytes");
        Some(IronwoodDomain::for_compact_action(
            &CompactAction::from_parts(nf_old, cmx, EphemeralKeyBytes(self.ephemeral_key), prefix),
        ))
    }
}

/// A note recovered from an output, with the address it was sent to and its memo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedNote {
    /// The note.
    pub note: Note,
    /// The payment address `(d, pk_d)` the note was sent to.
    pub recipient: Address,
    /// The memo.
    pub memo: [u8; MEMO_SIZE],
}

/// Why [`encrypt_note`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptError {
    /// The note is not addressed to the payment address in the receiver.
    RecipientMismatch,
    /// The note is not an Ironwood note (lead byte `0x03`). "A sender paying a hybrid Orchard
    /// Receiver MUST use the Ironwood pool" (F:215-216).
    NotIronwood,
}

/// `esk`, `ephemeralKey` and `op = pk_d || esk` for `note`, from `orchard`.
pub(crate) fn sender_values(note: &Note) -> ([u8; 32], Zeroizing<[u8; 64]>) {
    let esk = IronwoodDomain::derive_esk(note).expect("Orchard notes always derive esk");
    let epk = IronwoodDomain::ka_derive_public(note, &esk);
    let ephemeral_key = IronwoodDomain::epk_bytes(&epk).0;
    let op = Zeroizing::new(IronwoodDomain::outgoing_plaintext_bytes(note, &esk).0);
    (ephemeral_key, op)
}

/// Hybrid encryption of `note` to `receiver` (F:302-311).
///
/// `m` is the Xiphos encapsulation randomness. It MUST be chosen uniformly at random,
/// "independently of the other random choices for this note" (F:308). It is a parameter so
/// that tests and vectors are reproducible.
pub fn encrypt_note(
    note: &Note,
    memo: &[u8; MEMO_SIZE],
    receiver: &HybridReceiver,
    m: &[u8; 32],
) -> Result<NoteCiphertext, EncryptError> {
    if note.recipient() != *receiver.address() {
        return Err(EncryptError::RecipientMismatch);
    }
    if note.version() != NoteVersion::V3 {
        return Err(EncryptError::NotIronwood);
    }

    // F:304-307. `esk` is derived from the note's `rseed`, as for any Orchard note.
    let mut enc = [0u8; ENC_CIPHERTEXT_SIZE];
    enc[..NOTE_PLAINTEXT_SIZE].copy_from_slice(&IronwoodDomain::note_plaintext_bytes(note, memo).0);
    let (ephemeral_key, op) = sender_values(note);
    let pk_d: [u8; 32] = op[..32].try_into().expect("32 bytes");
    let esk: Zeroizing<[u8; 32]> = Zeroizing::new(op[32..].try_into().expect("32 bytes"));
    let shared_secret = ka_agree(&esk, &pk_d).expect("valid keys agree on a non-identity point");

    // F:309-311.
    let (ss_x, ct_x) = xiphos::encap(m, receiver.pk_x());
    let ss_x = Zeroizing::new(ss_x);
    let k_enc = Zeroizing::new(kdf_x_orchard(&shared_secret, &ephemeral_key, &ss_x));
    let tag = sym_encrypt(&k_enc, &mut enc[..NOTE_PLAINTEXT_SIZE]);
    enc[NOTE_PLAINTEXT_SIZE..].copy_from_slice(&tag);

    Ok(NoteCiphertext {
        ephemeral_key,
        ct_x,
        enc_ciphertext: enc,
    })
}

/// Seals an arbitrary 564-byte note plaintext for the recipient of `note`, under the hybrid
/// key derived from a caller-supplied Xiphos shared secret. Returns `ephemeralKey` and
/// `C^enc`.
///
/// **For tests only.** An honest sender uses [`encrypt_note`]. This exists so that tests can
/// build outputs that no honest sender produces — a plaintext that is not the note's, or a
/// shared secret that belongs to a Xiphos ciphertext which is not a valid encapsulation — and
/// check that decryption rejects them.
#[doc(hidden)]
pub fn seal_plaintext_unchecked(
    note: &Note,
    plaintext: &[u8; NOTE_PLAINTEXT_SIZE],
    ss_x: &[u8; 32],
) -> ([u8; 32], [u8; ENC_CIPHERTEXT_SIZE]) {
    let (ephemeral_key, op) = sender_values(note);
    let pk_d: [u8; 32] = op[..32].try_into().expect("32 bytes");
    let esk: Zeroizing<[u8; 32]> = Zeroizing::new(op[32..].try_into().expect("32 bytes"));
    let shared_secret = ka_agree(&esk, &pk_d).expect("valid keys agree on a non-identity point");
    let k_enc = Zeroizing::new(kdf_x_orchard(&shared_secret, &ephemeral_key, ss_x));
    let mut enc = [0u8; ENC_CIPHERTEXT_SIZE];
    enc[..NOTE_PLAINTEXT_SIZE].copy_from_slice(plaintext);
    let tag = sym_encrypt(&k_enc, &mut enc[..NOTE_PLAINTEXT_SIZE]);
    enc[NOTE_PLAINTEXT_SIZE..].copy_from_slice(&tag);
    (ephemeral_key, enc)
}

/// The 564-byte plaintext of `note` with `memo`, as [`encrypt_note`] encrypts it. For tests
/// that modify it before [`seal_plaintext_unchecked`].
#[doc(hidden)]
pub fn note_plaintext(note: &Note, memo: &[u8; MEMO_SIZE]) -> [u8; NOTE_PLAINTEXT_SIZE] {
    IronwoodDomain::note_plaintext_bytes(note, memo).0
}

/// `C^out` for a sender with an outgoing viewing key (F:315-320): `op = pk_d || esk`
/// encrypted under `ock = PRF^ock_ovk(cv, cm*, ephemeralKey)`.
///
/// This is byte for byte the `C^out` of a conventional Ironwood output for the same note. It
/// does not depend on `m`, on `ct^X` or on the receiver's Xiphos key.
pub fn encrypt_outgoing(
    note: &Note,
    ovk: &OutgoingViewingKey,
    cv: &ValueCommitment,
) -> [u8; OUT_CIPHERTEXT_SIZE] {
    let (ephemeral_key, op) = sender_values(note);
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let ock = IronwoodDomain::derive_ock(ovk, cv, &cmx, &EphemeralKeyBytes(ephemeral_key));
    encrypt_outgoing_unrecoverable(&ock.0, &op)
}

/// `C^out` for `ovk = ⊥` (F:312-314): the caller supplies a random `ock` and a random `op`.
/// Also the last step of [`encrypt_outgoing`].
pub fn encrypt_outgoing_unrecoverable(ock: &[u8; 32], op: &[u8; 64]) -> [u8; OUT_CIPHERTEXT_SIZE] {
    let mut out = [0u8; OUT_CIPHERTEXT_SIZE];
    out[..64].copy_from_slice(op);
    let tag = sym_encrypt(ock, &mut out[..64]);
    out[64..].copy_from_slice(&tag);
    out
}

/// Decrypts `C^enc` under `k_enc` and applies the checks of F:353-370 that do not depend on
/// who is decrypting. `parse` turns the compact plaintext into a note (with `pk_d` from the
/// incoming viewing key, or as recovered from `C^out`).
pub(crate) fn open_and_check(
    output: &HybridOutput,
    domain: &IronwoodDomain,
    k_enc: &[u8; 32],
    parse: impl FnOnce(
        &IronwoodDomain,
        &<IronwoodDomain as Domain>::CompactNotePlaintextBytes,
    ) -> Option<(Note, Address)>,
) -> Option<DecryptedNote> {
    // F:353.
    let mut plaintext = Zeroizing::new([0u8; NOTE_PLAINTEXT_SIZE]);
    plaintext.copy_from_slice(&output.enc_ciphertext[..NOTE_PLAINTEXT_SIZE]);
    let tag: [u8; TAG_SIZE] = output.enc_ciphertext[NOTE_PLAINTEXT_SIZE..]
        .try_into()
        .expect("16 bytes");
    if !sym_decrypt(k_enc, &mut plaintext[..], &tag) {
        return None;
    }
    check_plaintext(output, domain, &plaintext, parse)
}

/// The checks of F:354-370 on a decrypted note plaintext.
pub(crate) fn check_plaintext(
    output: &HybridOutput,
    domain: &IronwoodDomain,
    plaintext: &[u8; NOTE_PLAINTEXT_SIZE],
    parse: impl FnOnce(
        &IronwoodDomain,
        &<IronwoodDomain as Domain>::CompactNotePlaintextBytes,
    ) -> Option<(Note, Address)>,
) -> Option<DecryptedNote> {
    // F:354-355, F:357, F:362-369: lead byte, d, v, rseed, pk_d, ψ, rcm and the note
    // commitment are `orchard`'s.
    let plaintext = orchard::note_encryption::NoteBytesData(*plaintext);
    let (compact, memo) = domain.split_plaintext_at_memo(&plaintext)?;
    let (note, recipient) = parse(domain, &compact)?;

    // F:359-361: the ephemeral key derived from the note is the one in the output.
    let esk = IronwoodDomain::derive_esk(&note)?;
    let epk = IronwoodDomain::ka_derive_public(&note, &esk);
    if IronwoodDomain::epk_bytes(&epk).0 != output.ephemeral_key {
        return None;
    }

    // F:370.
    if ExtractedNoteCommitment::from(note.commitment()).to_bytes() != output.cmx {
        return None;
    }

    Some(DecryptedNote {
        note,
        recipient,
        memo,
    })
}

/// What the note-decryption closure does when a check fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureWork {
    /// Stop at the first failed check, as `zcash_note_encryption` does for conventional
    /// notes. This is what [`HybridIvk::try_decrypt`] uses.
    EarlyExit,
    /// After a failed check, still perform the remaining steps of F:354-370 on a fixed dummy
    /// plaintext: parse it, derive `pk_d`, re-derive the ephemeral key and compute the note
    /// commitment.
    ///
    /// **This is a cost model, not a constant-time implementation.** It exists to measure
    /// what a failed trial costs once it has to do the work of a successful one, as F:347-350
    /// requires ("accumulate failures and use constant-time selections and dummy
    /// intermediates rather than secret-dependent early exits, including after failed
    /// authenticated decryption"). It still branches on the outcome of every check.
    DummyWork,
}

/// The compact note plaintext the dummy work runs on: lead byte `0x03`, an all-zero
/// diversifier, value zero and a fixed `rseed`.
const DUMMY_COMPACT_PLAINTEXT: [u8; 52] = {
    let mut p = [0x2au8; 52];
    p[0] = 0x03;
    let mut i = 1;
    while i < 20 {
        p[i] = 0;
        i += 1;
    }
    p
};

/// The steps of F:354-370 on the dummy plaintext. The values are discarded; the return value
/// says whether every step ran (the dummy `rseed` is valid for all but a negligible fraction
/// of `ρ`).
fn dummy_work(domain: &IronwoodDomain, ivk: &HybridIvk) -> bool {
    let compact = orchard::note_encryption::NoteBytesData(DUMMY_COMPACT_PLAINTEXT);
    let Some((note, _)) =
        domain.parse_note_plaintext_without_memo_ivk(&ivk.prepared_ivk_c, &compact)
    else {
        return false;
    };
    let Some(esk) = IronwoodDomain::derive_esk(&note) else {
        return false;
    };
    let epk = IronwoodDomain::ka_derive_public(&note, &esk);
    core::hint::black_box(IronwoodDomain::epk_bytes(&epk));
    core::hint::black_box(ExtractedNoteCommitment::from(note.commitment()).to_bytes());
    true
}

impl HybridIvk {
    /// Decryption using an incoming viewing key (F:338-371).
    ///
    /// Returns the note only if the enclosing decryption succeeds **and** Xiphos accepts
    /// `ct^X` for the diversifier found in the note. Nothing is returned from a trial that
    /// fails either check (F:373).
    ///
    /// The closure handed to Xiphos is not constant-time; see the crate documentation.
    pub fn try_decrypt(&self, output: &HybridOutput) -> Option<DecryptedNote> {
        self.try_decrypt_with(output, FailureWork::EarlyExit)
    }

    /// Whether the dummy work of [`FailureWork::DummyWork`] runs to completion for this
    /// output. For tests and benchmarks: a cost model that silently skipped its work would
    /// measure nothing.
    #[doc(hidden)]
    pub fn dummy_work_is_complete(&self, output: &HybridOutput) -> bool {
        output
            .domain()
            .is_some_and(|domain| dummy_work(&domain, self))
    }

    /// [`HybridIvk::try_decrypt`] with a choice of what a failing closure does. The result is
    /// the same for both choices; only the work differs.
    pub fn try_decrypt_with(
        &self,
        output: &HybridOutput,
        failure_work: FailureWork,
    ) -> Option<DecryptedNote> {
        // F:340: a publicly invalid ephemeral key is rejected before anything secret is used.
        IronwoodDomain::epk(&EphemeralKeyBytes(output.ephemeral_key))?;
        let domain = output.domain()?;

        // F:341.
        let shared_secret = ka_agree_ivk(&self.ivk_c_scalar, &output.ephemeral_key)?;

        // F:343-371.
        let accepted =
            self.sk_x
                .decap::<DIVERSIFIER_SIZE, Option<DecryptedNote>>(&output.ct_x, |ss_x| {
                    let k_enc =
                        Zeroizing::new(kdf_x_orchard(&shared_secret, &output.ephemeral_key, ss_x));
                    let decrypted = open_and_check(output, &domain, &k_enc, |domain, compact| {
                        domain.parse_note_plaintext_without_memo_ivk(&self.prepared_ivk_c, compact)
                    });
                    if decrypted.is_none() && failure_work == FailureWork::DummyWork {
                        core::hint::black_box(dummy_work(&domain, self));
                    }
                    let (ok, diversifier) = match &decrypted {
                        Some(d) => (1u8, *d.recipient.diversifier().as_array()),
                        None => (0u8, [0u8; DIVERSIFIER_SIZE]),
                    };
                    ClosureOutput {
                        ok: Choice::from(ok),
                        diversifier,
                        value: decrypted,
                    }
                });
        Option::<Option<DecryptedNote>>::from(accepted).flatten()
    }
}

/// `op` as the `orchard` types `extract_pk_d` and `extract_esk` read it.
pub(crate) fn out_plaintext(op: &[u8; 64]) -> OutPlaintextBytes {
    OutPlaintextBytes(*op)
}
