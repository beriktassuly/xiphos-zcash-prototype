//! Recovery of a hybrid note by its sender, in two variants.
//!
//! The draft defines how `C^out` is built (F:312-320) and no operation that reads it. These
//! tests establish what its holder can do.
//!
//! * **Variant 1, as drafted.** `C^out` encrypts `pk_d || esk`. The outgoing viewing key
//!   opens `C^out` and yields the classical shared secret, and that is where it stops: the
//!   note key also needs `ss^X`, which depends on the sender's random `m`.
//! * **Variant 2, not in the draft.** `C^out` encrypts `pk_d || esk || m` (112 bytes instead
//!   of 80). The outgoing viewing key alone recovers the note.

mod common;

use core::convert::Infallible;

use common::{fvk, scenario};
use orchard::{
    keys::Scope,
    note::ExtractedNoteCommitment,
    note_encryption::{IronwoodDomain, NoteBytesData},
};
use rand_core::TryRng;
use xiphos_zcash::{
    HybridOutput, OUT_CIPHERTEXT_SIZE, encrypt_note, encrypt_outgoing,
    ovk::{
        EXTENDED_OUT_CIPHERTEXT_SIZE, ct_x_matches, encrypt_outgoing_with_m, open_out_ciphertext,
        recover_extended, recover_with_m,
    },
};
use zcash_note_encryption::{
    EphemeralKeyBytes, NoteEncryption, ShieldedOutput, try_output_recovery_with_ovk,
};

/// A random number generator that must never be asked for anything.
struct NoRandomness;

impl TryRng for NoRandomness {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("no randomness is needed when an outgoing viewing key is given")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("no randomness is needed when an outgoing viewing key is given")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Infallible> {
        panic!("no randomness is needed when an outgoing viewing key is given")
    }
}

/// A hybrid output as existing wallet code would read it.
struct AsConventional {
    ephemeral_key: [u8; 32],
    cmx: ExtractedNoteCommitment,
    enc: orchard::note_encryption::NoteCiphertextBytes,
    domain: IronwoodDomain,
}

impl AsConventional {
    fn new(output: &HybridOutput) -> Self {
        let cmx = Option::from(ExtractedNoteCommitment::from_bytes(&output.cmx)).unwrap();
        let nf = Option::from(orchard::note::Nullifier::from_bytes(&output.nf_old)).unwrap();
        Self {
            ephemeral_key: output.ephemeral_key,
            cmx,
            enc: NoteBytesData(output.enc_ciphertext),
            domain: IronwoodDomain::for_compact_action(
                &orchard::note_encryption::CompactAction::from_parts(
                    nf,
                    cmx,
                    EphemeralKeyBytes(output.ephemeral_key),
                    output.enc_ciphertext[..52].try_into().unwrap(),
                ),
            ),
        }
    }
}

impl ShieldedOutput<IronwoodDomain> for AsConventional {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.ephemeral_key)
    }
    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }
    fn enc_ciphertext(&self) -> Option<&orchard::note_encryption::NoteCiphertextBytes> {
        Some(&self.enc)
    }
    fn enc_ciphertext_compact(&self) -> orchard::note_encryption::CompactNoteCiphertextBytes {
        NoteBytesData(self.enc.0[..52].try_into().unwrap())
    }
}

// ---------------------------------------------------------------------------------------
// Variant 1: C^out as drafted
// ---------------------------------------------------------------------------------------

/// `C^out` of a hybrid output is byte for byte the `C^out` that `orchard` and
/// `zcash_note_encryption` produce for a conventional output carrying the same note.
#[test]
fn v1_c_out_is_the_conventional_c_out() {
    let s = scenario(0);
    let cmx = ExtractedNoteCommitment::from(s.note.commitment());
    let conventional =
        NoteEncryption::<IronwoodDomain>::new(Some(s.sender_ovk.clone()), s.note, s.memo)
            .encrypt_outgoing_plaintext(&s.cv, &cmx, &mut NoRandomness);
    assert_eq!(s.output.out_ciphertext, conventional);
    assert_eq!(s.output.out_ciphertext.len(), 80);
    assert_eq!(OUT_CIPHERTEXT_SIZE, 80);
}

/// `C^out` carries nothing about `m`: two encryptions of one note that differ only in `m`
/// have different `ct^X` and `C^enc` and the identical `C^out`.
#[test]
fn v1_c_out_does_not_depend_on_m() {
    let s = scenario(0);
    let other_m = [0xc3u8; 32];
    assert_ne!(other_m, s.m);
    let other = encrypt_note(&s.note, &s.memo, &s.receiver, &other_m).unwrap();

    assert_ne!(other.ct_x, s.output.ct_x);
    assert_ne!(other.enc_ciphertext, s.output.enc_ciphertext);
    assert_eq!(
        encrypt_outgoing(&s.note, &s.sender_ovk, &s.cv),
        s.output.out_ciphertext
    );
}

/// The outgoing viewing key opens `C^out` and recovers `pk_d` and `esk`...
#[test]
fn v1_ovk_opens_c_out() {
    let s = scenario(0);
    let opened = open_out_ciphertext(&s.sender_ovk, &s.output).expect("C^out opens");
    assert_eq!(
        opened.op[..32],
        s.receiver.address().to_raw_address_bytes()[11..]
    );

    // Another key does not open it.
    assert!(open_out_ciphertext(&fvk(8).to_ovk(Scope::External), &s.output).is_none());
}

/// ...and the existing recovery procedure, run on those values, does not recover the note.
/// This is `zcash_note_encryption`'s outgoing recovery, unchanged, with the right key.
#[test]
fn v1_conventional_ovk_recovery_fails_on_a_hybrid_output() {
    let s = scenario(0);
    let conventional = AsConventional::new(&s.output);
    assert!(
        try_output_recovery_with_ovk(
            &conventional.domain,
            &s.sender_ovk,
            &conventional,
            &s.cv,
            &s.output.out_ciphertext,
        )
        .is_none()
    );

    // Control: on a conventional output for the same note, the same call succeeds, so the
    // failure above is caused by the hybrid key derivation.
    let enc = NoteEncryption::<IronwoodDomain>::new(Some(s.sender_ovk.clone()), s.note, s.memo)
        .encrypt_note_plaintext();
    let mut as_conventional = s.output.clone();
    as_conventional.enc_ciphertext = enc.0;
    let conventional = AsConventional::new(&as_conventional);
    let (got, _, _) = try_output_recovery_with_ovk(
        &conventional.domain,
        &s.sender_ovk,
        &conventional,
        &s.cv,
        &s.output.out_ciphertext,
    )
    .expect("conventional output is recovered conventionally");
    assert_eq!(got, s.note);
}

/// What is missing is exactly `m`: given `m` from outside the output, recovery completes;
/// given any other value, it does not.
#[test]
fn v1_recovery_completes_only_with_m() {
    let s = scenario(2);
    let got = recover_with_m(&s.sender_ovk, &s.output, &s.m).expect("recovers with m");
    assert_eq!(got.note, s.note);
    assert_eq!(got.recipient, *s.receiver.address());
    assert_eq!(got.memo, s.memo);

    assert!(recover_with_m(&s.sender_ovk, &s.output, &[0u8; 32]).is_none());
    let mut near = s.m;
    near[0] ^= 1;
    assert!(recover_with_m(&s.sender_ovk, &s.output, &near).is_none());
    // m without the outgoing viewing key is not enough either.
    assert!(recover_with_m(&fvk(8).to_ovk(Scope::External), &s.output, &s.m).is_none());
}

/// The same gap without any outgoing viewing key: a party that holds the note's `rseed` and
/// its recipient derives `esk` from `rseed` (ZIP 212) and knows `pk_d`. That opens a
/// conventional output. It does not open a hybrid output as drafted; together with `m` it
/// does.
#[test]
fn v1_rseed_and_recipient_open_a_conventional_note_and_not_a_hybrid_one() {
    use zcash_note_encryption::{Domain, try_output_recovery_with_pkd_esk};

    let s = scenario(4);
    // What the holder of `rseed` and the recipient computes.
    let esk = IronwoodDomain::derive_esk(&s.note).expect("esk follows from rseed");
    let pk_d = IronwoodDomain::get_pk_d(&s.note);
    let op = IronwoodDomain::outgoing_plaintext_bytes(&s.note, &esk).0;

    // Conventional output for the same note: recovered.
    let enc = NoteEncryption::<IronwoodDomain>::new(None, s.note, s.memo).encrypt_note_plaintext();
    let mut as_conventional = s.output.clone();
    as_conventional.enc_ciphertext = enc.0;
    let conventional = AsConventional::new(&as_conventional);
    let (got, _, memo) =
        try_output_recovery_with_pkd_esk(&conventional.domain, pk_d, esk, &conventional)
            .expect("pk_d and esk open a conventional output");
    assert_eq!(got, s.note);
    assert_eq!(memo, s.memo);

    // Hybrid output as drafted: the same routine, with the same values, recovers nothing.
    let esk = IronwoodDomain::derive_esk(&s.note).expect("esk follows from rseed");
    let hybrid = AsConventional::new(&s.output);
    assert!(try_output_recovery_with_pkd_esk(&hybrid.domain, pk_d, esk, &hybrid).is_none());

    // With m as well, it is recovered; with a wrong m, not.
    let got = xiphos_zcash::ovk::recover_with_pkd_esk_and_m(&s.output, &op, &s.m)
        .expect("pk_d, esk and m open the hybrid output");
    assert_eq!(got.note, s.note);
    assert_eq!(got.memo, s.memo);
    assert!(xiphos_zcash::ovk::recover_with_pkd_esk_and_m(&s.output, &op, &[0u8; 32]).is_none());
}

// ---------------------------------------------------------------------------------------
// Variant 2: m in C^out (not in the draft)
// ---------------------------------------------------------------------------------------

/// With `m` in `C^out`, the outgoing viewing key alone recovers the note. No Xiphos key of
/// either party is used.
#[test]
fn v2_ovk_alone_recovers_the_note() {
    for j in [0u32, 5] {
        let s = scenario(j);
        let extended = encrypt_outgoing_with_m(&s.note, &s.sender_ovk, &s.cv, &s.m);
        assert_eq!(extended.len(), 112);
        assert_eq!(EXTENDED_OUT_CIPHERTEXT_SIZE, OUT_CIPHERTEXT_SIZE + 32);

        let got = recover_extended(&s.sender_ovk, &s.output, &extended).expect("recovers");
        assert_eq!(got.note, s.note, "index {j}");
        assert_eq!(got.recipient, *s.receiver.address(), "index {j}");
        assert_eq!(got.memo, s.memo, "index {j}");

        // The recipient's side is unchanged by what C^out contains.
        assert_eq!(s.recipient.try_decrypt(&s.output).unwrap().note, s.note);
    }
}

#[test]
fn v2_rejections() {
    let s = scenario(0);
    let other = scenario(1);
    let extended = encrypt_outgoing_with_m(&s.note, &s.sender_ovk, &s.cv, &s.m);
    assert!(recover_extended(&s.sender_ovk, &s.output, &extended).is_some());

    // Wrong outgoing viewing key.
    assert!(recover_extended(&fvk(8).to_ovk(Scope::External), &s.output, &extended).is_none());

    // Any modified byte of the extended C^out, including the part that carries m.
    for i in [0usize, 31, 32, 63, 64, 95, 96, 111] {
        let mut bad = extended;
        bad[i] ^= 1;
        assert!(
            recover_extended(&s.sender_ovk, &s.output, &bad).is_none(),
            "byte {i}"
        );
    }

    // An extended C^out that is authentic but carries a different m.
    let wrong_m = encrypt_outgoing_with_m(&s.note, &s.sender_ovk, &s.cv, &[0u8; 32]);
    assert!(recover_extended(&s.sender_ovk, &s.output, &wrong_m).is_none());

    // The extended C^out of another output.
    let foreign = encrypt_outgoing_with_m(&other.note, &other.sender_ovk, &other.cv, &other.m);
    assert!(recover_extended(&s.sender_ovk, &s.output, &foreign).is_none());

    // Modified public fields of the output.
    let mut o = s.output.clone();
    o.ct_x[100] ^= 1;
    assert!(recover_extended(&s.sender_ovk, &o, &extended).is_none());
    let mut o = s.output.clone();
    o.enc_ciphertext[0] ^= 1;
    assert!(recover_extended(&s.sender_ovk, &o, &extended).is_none());
    // cv enters PRF^ock, so a different value commitment gives a different ock.
    let mut o = s.output.clone();
    o.cv = common::cv(1).to_bytes();
    assert_ne!(o.cv, s.output.cv);
    assert!(recover_extended(&s.sender_ovk, &o, &extended).is_none());
}

/// The first 64 plaintext bytes of the extended `C^out` are the drafted `op`: the variant
/// appends to it and changes nothing else. (The ciphertext prefix is the same because the
/// AEAD is a stream cipher under the same key; only the tag differs.)
#[test]
fn v2_extends_the_drafted_plaintext() {
    let s = scenario(0);
    let extended = encrypt_outgoing_with_m(&s.note, &s.sender_ovk, &s.cv, &s.m);
    assert_eq!(extended[..64], s.output.out_ciphertext[..64]);
    assert_ne!(extended[96..], s.output.out_ciphertext[64..]);
}

/// Outgoing recovery does not validate `ct^X`; it cannot, without the recipient's Xiphos
/// public key. A sender that kept that key can check.
#[test]
fn v2_ct_x_can_be_checked_only_with_the_recipients_public_key() {
    let s = scenario(0);
    assert!(ct_x_matches(&s.m, s.receiver.pk_x(), &s.output.ct_x));
    assert!(!ct_x_matches(&[0u8; 32], s.receiver.pk_x(), &s.output.ct_x));
    assert!(!ct_x_matches(
        &s.m,
        scenario(1).receiver.pk_x(),
        &s.output.ct_x
    ));
}
