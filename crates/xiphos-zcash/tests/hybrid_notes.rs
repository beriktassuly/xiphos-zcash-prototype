//! Hybrid encryption and decryption of Ironwood notes (F:231-373).

mod common;

use common::{cv, fvk, memo, note, scenario};
use orchard::{
    keys::Scope,
    note::{NoteVersion, RandomSeed, Rho},
    note_encryption::IronwoodDomain,
    value::NoteValue,
};
use xiphos_zcash::{
    CT_X_SIZE, ENC_CIPHERTEXT_SIZE, EncryptError, FailureWork, HybridIvk, HybridOutput,
    HybridReceiver, OUT_CIPHERTEXT_SIZE, encrypt_note, encrypt_outgoing,
    encrypt_outgoing_unrecoverable,
};
use zcash_note_encryption::{Domain, ShieldedOutput, try_note_decryption};

#[test]
fn sizes() {
    assert_eq!(CT_X_SIZE, 1088);
    assert_eq!(ENC_CIPHERTEXT_SIZE, 580);
    assert_eq!(OUT_CIPHERTEXT_SIZE, 80);
}

/// The recipient recovers the note, the address and the memo, at several diversifier indices
/// and with nothing but its paired incoming viewing keys: it keeps no list of receivers
/// (F:133-135, F:222-224).
#[test]
fn round_trip_external_scope() {
    for j in [0u32, 1, 2, 77, 65_536] {
        let s = scenario(j);
        let got = s.recipient.try_decrypt(&s.output).expect("decrypts");
        assert_eq!(got.note, s.note, "index {j}");
        assert_eq!(got.recipient, *s.receiver.address(), "index {j}");
        assert_eq!(got.memo, s.memo, "index {j}");
        assert_eq!(got.note.version(), NoteVersion::V3);
    }
}

/// The same for the internal scope (change), and the two scopes do not open each other's
/// notes (F:191-192).
#[test]
fn round_trip_internal_scope_and_scope_separation() {
    let fvk = fvk(7);
    let external = HybridIvk::from_fvk(&fvk, Scope::External);
    let internal = HybridIvk::from_fvk(&fvk, Scope::Internal);

    let receiver = internal.receiver_at(0u32);
    let note = note(&receiver, 123, 1);
    let ciphertext = encrypt_note(&note, &memo(1), &receiver, &[9u8; 32]).unwrap();
    let cv = cv(123);
    let c_out = encrypt_outgoing(&note, &fvk.to_ovk(Scope::Internal), &cv);
    let output = HybridOutput::assemble(&note, &cv, ciphertext, c_out);

    assert_eq!(internal.try_decrypt(&output).expect("decrypts").note, note);
    assert!(external.try_decrypt(&output).is_none());
}

/// Another account does not open the note.
#[test]
fn other_accounts_do_not_decrypt() {
    let s = scenario(0);
    for n in [8u8, 9] {
        for scope in [Scope::External, Scope::Internal] {
            assert!(
                HybridIvk::from_fvk(&fvk(n), scope)
                    .try_decrypt(&s.output)
                    .is_none()
            );
        }
    }
}

/// The point of the hybrid construction (F:129-131): the classical key alone does not open
/// the note, and neither does the Xiphos key alone.
#[test]
fn neither_half_of_the_key_is_enough() {
    let s = scenario(0);
    let good = s.recipient.to_bytes();
    let other = HybridIvk::from_fvk(&fvk(8), Scope::External).to_bytes();

    // Right ivk_c, someone else's ivk^X.
    let mut classical_only = good;
    classical_only[64..].copy_from_slice(&other[64..]);
    assert!(
        HybridIvk::from_bytes(&classical_only)
            .unwrap()
            .try_decrypt(&s.output)
            .is_none()
    );

    // Someone else's ivk_c, right ivk^X.
    let mut xiphos_only = good;
    xiphos_only[..64].copy_from_slice(&other[..64]);
    assert!(
        HybridIvk::from_bytes(&xiphos_only)
            .unwrap()
            .try_decrypt(&s.output)
            .is_none()
    );

    // Both right, as a control.
    assert!(
        HybridIvk::from_bytes(&good)
            .unwrap()
            .try_decrypt(&s.output)
            .is_some()
    );
}

/// A wrapper that presents a hybrid output to `zcash_note_encryption` as an ordinary one,
/// the way existing wallet code would read it.
struct AsConventional<'a>(
    &'a HybridOutput,
    orchard::note::ExtractedNoteCommitment,
    orchard::note_encryption::NoteCiphertextBytes,
);

impl<'a> AsConventional<'a> {
    fn new(output: &'a HybridOutput) -> Self {
        Self(
            output,
            Option::from(orchard::note::ExtractedNoteCommitment::from_bytes(
                &output.cmx,
            ))
            .unwrap(),
            orchard::note_encryption::NoteBytesData(output.enc_ciphertext),
        )
    }

    fn domain(&self) -> IronwoodDomain {
        let nf = Option::from(orchard::note::Nullifier::from_bytes(&self.0.nf_old)).unwrap();
        IronwoodDomain::for_compact_action(&orchard::note_encryption::CompactAction::from_parts(
            nf,
            self.1,
            zcash_note_encryption::EphemeralKeyBytes(self.0.ephemeral_key),
            self.0.enc_ciphertext[..52].try_into().unwrap(),
        ))
    }
}

impl ShieldedOutput<IronwoodDomain> for AsConventional<'_> {
    fn ephemeral_key(&self) -> zcash_note_encryption::EphemeralKeyBytes {
        zcash_note_encryption::EphemeralKeyBytes(self.0.ephemeral_key)
    }
    fn cmstar(&self) -> &orchard::note::ExtractedNoteCommitment {
        &self.1
    }
    fn enc_ciphertext(&self) -> Option<&orchard::note_encryption::NoteCiphertextBytes> {
        Some(&self.2)
    }
    fn enc_ciphertext_compact(&self) -> orchard::note_encryption::CompactNoteCiphertextBytes {
        orchard::note_encryption::NoteBytesData(self.0.enc_ciphertext[..52].try_into().unwrap())
    }
}

/// Conventional Ironwood trial decryption with the right classical key does not recognise a
/// hybrid output: a wallet gets no classical-only signal that the output is its own.
#[test]
fn conventional_trial_decryption_does_not_recognise_a_hybrid_output() {
    let s = scenario(0);
    let conventional = AsConventional::new(&s.output);
    let prepared = s.recipient.ivk_c().prepare();
    assert!(try_note_decryption(&conventional.domain(), &prepared, &conventional).is_none());

    // Control: the same code path does open a conventional output for the same note, so the
    // `None` above is about the hybrid key derivation and not about the wrapper.
    let enc = zcash_note_encryption::NoteEncryption::<IronwoodDomain>::new(None, s.note, s.memo)
        .encrypt_note_plaintext();
    let mut as_conventional = s.output.clone();
    as_conventional.enc_ciphertext = enc.0;
    let conventional = AsConventional::new(&as_conventional);
    let (got, _, _) = try_note_decryption(&conventional.domain(), &prepared, &conventional)
        .expect("conventional output decrypts conventionally");
    assert_eq!(got, s.note);
    // ...and the hybrid path does not accept that conventional output.
    assert!(s.recipient.try_decrypt(&as_conventional).is_none());
}

/// Changing any field the decryption reads makes it fail.
#[test]
fn tampering_is_rejected() {
    let s = scenario(3);
    let other = scenario(4);
    assert!(s.recipient.try_decrypt(&s.output).is_some());

    let cases: Vec<(&str, HybridOutput)> = vec![
        ("ct_x, first byte", {
            let mut o = s.output.clone();
            o.ct_x[0] ^= 1;
            o
        }),
        ("ct_x, last byte", {
            let mut o = s.output.clone();
            o.ct_x[CT_X_SIZE - 1] ^= 0x80;
            o
        }),
        ("ct_x of another output", {
            let mut o = s.output.clone();
            o.ct_x = other.output.ct_x;
            o
        }),
        ("enc_ciphertext, compact part", {
            let mut o = s.output.clone();
            o.enc_ciphertext[20] ^= 1;
            o
        }),
        ("enc_ciphertext, memo", {
            let mut o = s.output.clone();
            o.enc_ciphertext[300] ^= 1;
            o
        }),
        ("enc_ciphertext, tag", {
            let mut o = s.output.clone();
            o.enc_ciphertext[ENC_CIPHERTEXT_SIZE - 1] ^= 1;
            o
        }),
        ("ephemeral_key of another output", {
            let mut o = s.output.clone();
            o.ephemeral_key = other.output.ephemeral_key;
            o
        }),
        ("ephemeral_key that is not a point", {
            let mut o = s.output.clone();
            o.ephemeral_key = [0xff; 32];
            o
        }),
        ("cmx", {
            let mut o = s.output.clone();
            o.cmx = other.output.cmx;
            o
        }),
        ("nf_old", {
            let mut o = s.output.clone();
            o.nf_old = other.output.nf_old;
            o
        }),
    ];
    assert_eq!(cases.len(), 10);
    for (what, output) in cases {
        assert!(s.recipient.try_decrypt(&output).is_none(), "{what}");
    }

    // cv and C^out are not read by incoming decryption.
    let mut o = s.output.clone();
    o.cv = cv(1).to_bytes();
    assert_ne!(o.cv, s.output.cv);
    o.out_ciphertext[0] ^= 1;
    assert!(s.recipient.try_decrypt(&o).is_some());
}

/// `ovk = ⊥` (F:312-314): the recipient is unaffected.
#[test]
fn unrecoverable_outgoing_ciphertext() {
    let s = scenario(0);
    let mut output = s.output.clone();
    output.out_ciphertext = encrypt_outgoing_unrecoverable(&[0x21; 32], &[0x43; 64]);
    assert_eq!(output.out_ciphertext.len(), 80);
    assert_eq!(s.recipient.try_decrypt(&output).unwrap().note, s.note);
    assert!(xiphos_zcash::ovk::open_out_ciphertext(&s.sender_ovk, &output).is_none());
}

#[test]
fn encryption_refuses_inconsistent_inputs() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let r0 = ivk.receiver_at(0u32);
    let r1 = ivk.receiver_at(1u32);

    // A note addressed to one receiver cannot be encrypted to another.
    assert_eq!(
        encrypt_note(&note(&r0, 1, 0), &memo(0), &r1, &[0; 32]).err(),
        Some(EncryptError::RecipientMismatch)
    );

    // A hybrid Orchard receiver is paid in the Ironwood pool only (F:215-216).
    let rho = Option::<Rho>::from(Rho::from_bytes(&[1u8; 32].map(|b| b & 0x3f))).unwrap();
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes([2u8; 32], &rho)).unwrap();
    let v2 = Option::<orchard::Note>::from(orchard::Note::from_parts(
        *r0.address(),
        NoteValue::from_raw(1),
        rho,
        rseed,
        NoteVersion::V2,
    ))
    .unwrap();
    assert_eq!(
        encrypt_note(&v2, &memo(0), &r0, &[0; 32]).err(),
        Some(EncryptError::NotIronwood)
    );
}

/// The Xiphos check at the level of notes. A receiver whose Xiphos half belongs to a
/// *different diversifier of the same recipient* gives an output whose enclosing decryption
/// succeeds in full: right key, right note, right commitment. Only the re-encryption check of
/// Xiphos fails, because the ciphertext was made for another diversified key. The recipient
/// must not see the note (F:343-350, F:373), and does not.
#[test]
fn mismatched_receiver_halves_are_rejected_after_the_note_decrypts() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let honest = ivk.receiver_at(0u32);
    let mixed = HybridReceiver::from_parts(*honest.address(), *ivk.receiver_at(1u32).pk_x());

    // The sender sees nothing wrong: the receiver parses and encryption succeeds.
    assert!(HybridReceiver::from_bytes(&mixed.to_bytes()).is_ok());
    let note = note(&mixed, 5, 0);
    let m = [0x77u8; 32];
    let ciphertext = encrypt_note(&note, &memo(0), &mixed, &m).unwrap();
    let cv = cv(5);
    let c_out = encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]);
    let output = HybridOutput::assemble(&note, &cv, ciphertext, c_out);

    assert!(ivk.try_decrypt(&output).is_none());

    // Control: the identical note and randomness to the honest receiver is accepted, so the
    // rejection above is the Xiphos check and nothing else.
    let ciphertext = encrypt_note(&note, &memo(0), &honest, &m).unwrap();
    let output = HybridOutput::assemble(&note, &cv, ciphertext, c_out);
    assert_eq!(ivk.try_decrypt(&output).unwrap().note, note);
}

/// A receiver whose Xiphos half belongs to someone else: the recipient cannot even derive
/// the note key.
#[test]
fn foreign_xiphos_key_in_a_receiver_makes_the_note_unreadable() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let honest = ivk.receiver_at(0u32);
    let mixed = HybridReceiver::from_parts(*honest.address(), *stranger.receiver_at(0u32).pk_x());

    let note = note(&mixed, 5, 0);
    let ciphertext = encrypt_note(&note, &memo(0), &mixed, &[0x77u8; 32]).unwrap();
    let cv = cv(5);
    let output = HybridOutput::assemble(
        &note,
        &cv,
        ciphertext,
        encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]),
    );
    assert!(ivk.try_decrypt(&output).is_none());
    assert!(stranger.try_decrypt(&output).is_none());
}

/// Encryption is a function of its inputs, and `m` reaches `ct^X` and `C^enc` only.
#[test]
fn encryption_is_deterministic_in_its_inputs() {
    let s = scenario(0);
    let again = encrypt_note(&s.note, &s.memo, &s.receiver, &s.m).unwrap();
    assert_eq!(again.ct_x, s.output.ct_x);
    assert_eq!(again.enc_ciphertext, s.output.enc_ciphertext);
    assert_eq!(again.ephemeral_key, s.output.ephemeral_key);

    let other_m = encrypt_note(&s.note, &s.memo, &s.receiver, &[1u8; 32]).unwrap();
    assert_ne!(other_m.ct_x, s.output.ct_x);
    assert_ne!(other_m.enc_ciphertext, s.output.enc_ciphertext);
    assert_eq!(other_m.ephemeral_key, s.output.ephemeral_key);

    // The ephemeral key is the one orchard derives for the note.
    let esk = IronwoodDomain::derive_esk(&s.note).unwrap();
    let epk = IronwoodDomain::ka_derive_public(&s.note, &esk);
    assert_eq!(IronwoodDomain::epk_bytes(&epk).0, s.output.ephemeral_key);
}

/// The cost model for a failed trial (`FailureWork::DummyWork`) changes the work and never the
/// answer, and its dummy work does run.
#[test]
fn dummy_work_changes_nothing_but_the_work() {
    for j in [0u32, 1, 2, 3] {
        let s = scenario(j);
        let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
        let mut tampered = s.output.clone();
        tampered.enc_ciphertext[0] ^= 1;

        for (ivk, output) in [
            (&s.recipient, &s.output),
            (&s.recipient, &tampered),
            (&stranger, &s.output),
        ] {
            assert_eq!(
                ivk.try_decrypt_with(output, FailureWork::DummyWork),
                ivk.try_decrypt_with(output, FailureWork::EarlyExit),
                "index {j}"
            );
            assert!(ivk.dummy_work_is_complete(output), "index {j}");
        }
    }
}

/// The compact forms, by serialization: 148 bytes for a conventional action, as
/// `orchard::note_encryption::CompactAction` holds it, and 1,236 bytes for an action of the
/// new bundle variant (F:441-443).
#[test]
fn compact_sizes() {
    let s = scenario(0);
    let conventional = s.output.compact_conventional();
    let hybrid = s.output.compact_hybrid();
    assert_eq!(conventional.len(), 148);
    assert_eq!(hybrid.len(), 1236);
    assert_eq!(hybrid.len() - conventional.len(), CT_X_SIZE);

    // The conventional form is the four fields of orchard's compact action.
    assert_eq!(conventional[..32], s.output.nf_old);
    assert_eq!(conventional[32..64], s.output.cmx);
    assert_eq!(conventional[64..96], s.output.ephemeral_key);
    assert_eq!(conventional[96..], s.output.enc_ciphertext[..52]);
    // The hybrid form inserts ct_x after ephemeralKey and changes nothing else.
    assert_eq!(hybrid[..96], conventional[..96]);
    assert_eq!(hybrid[96..96 + CT_X_SIZE], s.output.ct_x);
    assert_eq!(hybrid[96 + CT_X_SIZE..], conventional[96..]);
}
