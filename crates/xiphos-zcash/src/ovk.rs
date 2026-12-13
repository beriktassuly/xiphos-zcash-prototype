//! Recovery of a hybrid note by its sender, with an outgoing viewing key.
//!
//! **The draft does not specify this operation.** It specifies how the sender builds `C^out`
//! (F:312-320) and how a recipient decrypts with an incoming viewing key (F:325-371), and
//! nothing else reads `C^out`. This module looks at what a holder of the outgoing viewing key
//! can do, in two variants.
//!
//! # Variant 1: `C^out` as drafted
//!
//! `C^out` encrypts `op = pk_d || esk` (F:319), exactly as for a conventional note.
//! [`open_out_ciphertext`] recovers `pk_d` and `esk`, and from them the classical shared
//! secret. The note key, however, is
//! `K^enc = KDF^XOrchard(sharedSecret, ephemeralKey, ss^X)` (F:310), and
//! `ss^X = XiphosEncap(m, pk^X_d).0` depends on the sender's random `m` (F:308-309), which is
//! not in `op`. The only other route to `ss^X` is `XiphosDecap` with the recipient's
//! `ivk^X`. So `C^out` as drafted is not enough to open `C^enc`.
//!
//! [`recover_with_m`] completes the recovery when `m` is supplied from elsewhere, which shows
//! that `m` is exactly what is missing.
//!
//! # Variant 2: `m` in `C^out` (not in the draft)
//!
//! [`encrypt_outgoing_with_m`] encrypts `op' = pk_d || esk || m`, 96 bytes, so that `C^out`
//! grows from 80 to 112 bytes. [`recover_extended`] then opens the note with the outgoing
//! viewing key alone: the Xiphos shared secret is a function of `m` and the ciphertext only
//! (X:199-200), so no Xiphos key is needed.
//!
//! This is an experiment to make the question concrete. It changes a consensus-visible field
//! length and has had no analysis. Two things to keep in mind:
//!
//! * recovery does not validate `ct^X`. The sender made it, so there is nothing to defend
//!   against in the usual reading of outgoing recovery; a wallet that also knows `pk^X_d`
//!   can check it with [`ct_x_matches`].
//! * whoever learns `ovk` learns `m`, and with it the note. That is what an outgoing viewing
//!   key is for, but it also means `m` is now protected by `PRF^ock` and the AEAD rather
//!   than by Xiphos.

use orchard::{
    Note, keys::OutgoingViewingKey, note::ExtractedNoteCommitment, note_encryption::IronwoodDomain,
    value::ValueCommitment,
};
use subtle::ConstantTimeEq;
use xiphos::params::{CT_SIZE, PK_SIZE};
use zcash_note_encryption::{Domain, EphemeralKeyBytes};
use zeroize::Zeroizing;

use crate::kdf::{ka_agree, kdf_x_orchard};
use crate::note_encryption::{
    DecryptedNote, HybridOutput, OUT_CIPHERTEXT_SIZE, TAG_SIZE, open_and_check, out_plaintext,
    sender_values, sym_decrypt, sym_encrypt,
};

/// Length of the extended `C^out` of variant 2: `pk_d || esk || m` and the tag.
pub const EXTENDED_OUT_CIPHERTEXT_SIZE: usize = 96 + TAG_SIZE;

const _: () = assert!(EXTENDED_OUT_CIPHERTEXT_SIZE == OUT_CIPHERTEXT_SIZE + 32);

/// What the drafted `C^out` gives the holder of the outgoing viewing key.
pub struct OutgoingPlaintext {
    /// `op = pk_d || esk` (F:319).
    pub op: Zeroizing<[u8; 64]>,
    /// The encoding of the classical shared secret `KA.Agree(esk, pk_d)`.
    pub enc32_shared_secret: Zeroizing<[u8; 32]>,
}

fn ock(ovk: &OutgoingViewingKey, output: &HybridOutput) -> Option<Zeroizing<[u8; 32]>> {
    let cv = Option::from(ValueCommitment::from_bytes(&output.cv))?;
    let ock = IronwoodDomain::derive_ock(
        ovk,
        &cv,
        &output.cmx,
        &EphemeralKeyBytes(output.ephemeral_key),
    );
    Some(Zeroizing::new(ock.0))
}

/// Variant 1, first half: decrypts the drafted `C^out` and performs the classical key
/// agreement. This is as far as the outgoing viewing key alone reaches.
pub fn open_out_ciphertext(
    ovk: &OutgoingViewingKey,
    output: &HybridOutput,
) -> Option<OutgoingPlaintext> {
    let ock = ock(ovk, output)?;
    let mut op = Zeroizing::new([0u8; 64]);
    op.copy_from_slice(&output.out_ciphertext[..64]);
    let tag: [u8; TAG_SIZE] = output.out_ciphertext[64..].try_into().expect("16 bytes");
    if !sym_decrypt(&ock, &mut op[..], &tag) {
        return None;
    }
    let enc32_shared_secret = agree(&op)?;
    Some(OutgoingPlaintext {
        op,
        enc32_shared_secret,
    })
}

fn agree(op: &[u8; 64]) -> Option<Zeroizing<[u8; 32]>> {
    let pk_d: [u8; 32] = op[..32].try_into().expect("32 bytes");
    let esk: Zeroizing<[u8; 32]> = Zeroizing::new(op[32..].try_into().expect("32 bytes"));
    ka_agree(&esk, &pk_d)
}

/// Opens `C^enc` given `op` and `m`, with the checks of outgoing recovery for a conventional
/// note: the note's own `esk` equals the one in `op`, and the ephemeral key and the
/// commitment match the output.
fn recover(output: &HybridOutput, op: &[u8; 64], m: &[u8; 32]) -> Option<DecryptedNote> {
    IronwoodDomain::epk(&EphemeralKeyBytes(output.ephemeral_key))?;
    let domain = output.domain()?;
    let op_bytes = out_plaintext(op);
    let pk_d = IronwoodDomain::extract_pk_d(&op_bytes)?;
    let esk = IronwoodDomain::extract_esk(&op_bytes)?;
    let shared_secret = agree(op)?;

    // X:199-200: the Xiphos shared secret from the encapsulation randomness and the
    // ciphertext. No Xiphos key is involved.
    let ss_x = Zeroizing::new(xiphos::unchecked::shared_key(m, &output.ct_x));
    let k_enc = Zeroizing::new(kdf_x_orchard(&shared_secret, &output.ephemeral_key, &ss_x));

    let decrypted = open_and_check(output, &domain, &k_enc, |domain, compact| {
        domain.parse_note_plaintext_without_memo_ovk(&pk_d, compact)
    })?;
    let derived_esk = IronwoodDomain::derive_esk(&decrypted.note)?;
    if !bool::from(derived_esk.ct_eq(&esk)) {
        return None;
    }
    Some(decrypted)
}

/// Recovery by whoever holds the sender's secrets of the note directly rather than through
/// `C^out`: `op = pk_d || esk`, where `esk` follows from the note's `rseed` (ZIP 212), and
/// `m`. No outgoing viewing key is involved and `output.out_ciphertext` is not read.
///
/// For a conventional note `pk_d` and `esk` are enough
/// (`zcash_note_encryption::try_output_recovery_with_pkd_esk`); for a hybrid note as drafted
/// they are not, and this function shows what else is needed.
pub fn recover_with_pkd_esk_and_m(
    output: &HybridOutput,
    op: &[u8; 64],
    m: &[u8; 32],
) -> Option<DecryptedNote> {
    recover(output, op, m)
}

/// Variant 1, second half: completes the recovery when `m` is known from somewhere other
/// than the output (for example, a sender that stored it).
pub fn recover_with_m(
    ovk: &OutgoingViewingKey,
    output: &HybridOutput,
    m: &[u8; 32],
) -> Option<DecryptedNote> {
    let opened = open_out_ciphertext(ovk, output)?;
    recover(output, &opened.op, m)
}

/// Variant 2: `C^out` over `op' = pk_d || esk || m`. **Not in the draft.**
pub fn encrypt_outgoing_with_m(
    note: &Note,
    ovk: &OutgoingViewingKey,
    cv: &ValueCommitment,
    m: &[u8; 32],
) -> [u8; EXTENDED_OUT_CIPHERTEXT_SIZE] {
    let (ephemeral_key, op) = sender_values(note);
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let ock = Zeroizing::new(
        IronwoodDomain::derive_ock(ovk, cv, &cmx, &EphemeralKeyBytes(ephemeral_key)).0,
    );
    let mut out = [0u8; EXTENDED_OUT_CIPHERTEXT_SIZE];
    out[..64].copy_from_slice(&op[..]);
    out[64..96].copy_from_slice(m);
    let tag = sym_encrypt(&ock, &mut out[..96]);
    out[96..].copy_from_slice(&tag);
    out
}

/// Variant 2: recovers the note from `output` and the extended `C^out`, with the outgoing
/// viewing key alone. `output.out_ciphertext` is not read. **Not in the draft.**
pub fn recover_extended(
    ovk: &OutgoingViewingKey,
    output: &HybridOutput,
    extended_out_ciphertext: &[u8; EXTENDED_OUT_CIPHERTEXT_SIZE],
) -> Option<DecryptedNote> {
    let ock = ock(ovk, output)?;
    let mut op_m = Zeroizing::new([0u8; 96]);
    op_m.copy_from_slice(&extended_out_ciphertext[..96]);
    let tag: [u8; TAG_SIZE] = extended_out_ciphertext[96..].try_into().expect("16 bytes");
    if !sym_decrypt(&ock, &mut op_m[..], &tag) {
        return None;
    }
    let op: Zeroizing<[u8; 64]> = Zeroizing::new(op_m[..64].try_into().expect("64 bytes"));
    let m: Zeroizing<[u8; 32]> = Zeroizing::new(op_m[64..].try_into().expect("32 bytes"));
    recover(output, &op, &m)
}

/// Whether `ct_x` is the honest encapsulation of `m` to `pk_x`. A sender that kept the
/// recipient's Xiphos public key can use this after either recovery.
pub fn ct_x_matches(m: &[u8; 32], pk_x: &[u8; PK_SIZE], ct_x: &[u8; CT_SIZE]) -> bool {
    let (_, expected) = xiphos::encap(m, pk_x);
    bool::from(expected.ct_eq(ct_x))
}
