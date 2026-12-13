//! The experimental order of hybrid note decryption (`xiphos_zcash::deferred`): closure =
//! KDF + selecting AEAD + diversifier; Xiphos validation; note checks only after acceptance.
//! **Not part of the draft.**

mod common;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use common::{cv, fvk, memo, note, scenario};
use orchard::keys::Scope;
use xiphos_zcash::{
    CT_X_SIZE, ENC_CIPHERTEXT_SIZE, HybridIvk, HybridOutput, HybridReceiver,
    deferred::{AcceptedPlaintext, sym_decrypt_select},
    encrypt_note, encrypt_outgoing_unrecoverable,
};

/// Encrypts with the `chacha20poly1305` crate, as Zcash note encryption does.
fn seal<const N: usize>(key: &[u8; 32], plaintext: &[u8; N]) -> ([u8; N], [u8; 16]) {
    let mut buf = *plaintext;
    let tag = ChaCha20Poly1305::new(&(*key).into())
        .encrypt_inout_detached(&Nonce::default(), &[], (&mut buf[..]).into())
        .unwrap();
    (buf, tag.into())
}

/// Decrypts with the `chacha20poly1305` crate.
fn open<const N: usize>(key: &[u8; 32], ciphertext: &[u8; N], tag: &[u8; 16]) -> Option<[u8; N]> {
    let mut buf = *ciphertext;
    ChaCha20Poly1305::new(&(*key).into())
        .decrypt_inout_detached(
            &Nonce::default(),
            &[],
            (&mut buf[..]).into(),
            &(*tag).into(),
        )
        .ok()
        .map(|()| buf)
}

/// The selecting decryption agrees with the crate on one length: on the honest ciphertext,
/// and on every single-bit change of the ciphertext, the tag and the key that is tried.
fn agrees_with_the_crate<const N: usize>() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(N as u8));
    let plaintext: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x5a);
    let (ciphertext, tag) = seal(&key, &plaintext);

    let (ok, got) = sym_decrypt_select(&key, &ciphertext, &tag);
    assert!(bool::from(ok), "length {N}");
    assert_eq!(*got, plaintext, "length {N}");
    assert_eq!(open(&key, &ciphertext, &tag), Some(plaintext), "length {N}");

    let rejected = |key: &[u8; 32], ciphertext: &[u8; N], tag: &[u8; 16], what: &str| {
        let (ok, got) = sym_decrypt_select(key, ciphertext, tag);
        assert!(!bool::from(ok), "length {N}: {what}");
        assert_eq!(*got, [0u8; N], "length {N}: {what}: nothing is released");
        assert_eq!(open(key, ciphertext, tag), None, "length {N}: {what}");
    };
    for bit in 0..N * 8 {
        let mut c = ciphertext;
        c[bit / 8] ^= 1 << (bit % 8);
        rejected(&key, &c, &tag, "ciphertext bit");
    }
    for bit in 0..128 {
        let mut t = tag;
        t[bit / 8] ^= 1 << (bit % 8);
        rejected(&key, &ciphertext, &t, "tag bit");
    }
    for bit in (0..256).step_by(5) {
        let mut k = key;
        k[bit / 8] ^= 1 << (bit % 8);
        rejected(&k, &ciphertext, &tag, "key bit");
    }
}

/// Lengths on both sides of the 16-byte Poly1305 block and the 64-byte ChaCha20 block, and
/// the two that note encryption uses.
#[test]
fn selecting_aead_agrees_with_chacha20poly1305() {
    agrees_with_the_crate::<0>();
    agrees_with_the_crate::<1>();
    agrees_with_the_crate::<15>();
    agrees_with_the_crate::<16>();
    agrees_with_the_crate::<17>();
    agrees_with_the_crate::<63>();
    agrees_with_the_crate::<64>();
    agrees_with_the_crate::<65>();
    agrees_with_the_crate::<564>();
}

/// The experimental order returns exactly what the drafted order returns.
#[test]
fn same_answer_as_the_drafted_order() {
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let internal = HybridIvk::from_fvk(&fvk(7), Scope::Internal);

    for j in [0u32, 1, 2, 77] {
        let s = scenario(j);
        let other = scenario(j + 100);

        let mut outputs: Vec<(&str, HybridOutput)> = vec![("honest", s.output.clone())];
        let mut tampered = |what: &'static str, f: &dyn Fn(&mut HybridOutput)| {
            let mut o = s.output.clone();
            f(&mut o);
            outputs.push((what, o));
        };
        tampered("ct_x first byte", &|o| o.ct_x[0] ^= 1);
        tampered("ct_x last byte", &|o| o.ct_x[CT_X_SIZE - 1] ^= 0x80);
        tampered("ct_x of another output", &|o| o.ct_x = other.output.ct_x);
        tampered("enc compact part", &|o| o.enc_ciphertext[20] ^= 1);
        tampered("enc memo", &|o| o.enc_ciphertext[300] ^= 1);
        tampered("enc tag", &|o| {
            o.enc_ciphertext[ENC_CIPHERTEXT_SIZE - 1] ^= 1
        });
        tampered("ephemeral_key of another output", &|o| {
            o.ephemeral_key = other.output.ephemeral_key
        });
        tampered("ephemeral_key not a point", &|o| {
            o.ephemeral_key = [0xff; 32]
        });
        tampered("cmx", &|o| o.cmx = other.output.cmx);
        tampered("nf_old", &|o| o.nf_old = other.output.nf_old);
        assert_eq!(outputs.len(), 11);

        for (what, output) in &outputs {
            for (who, ivk) in [
                ("owner", &s.recipient),
                ("stranger", &stranger),
                ("internal", &internal),
            ] {
                assert_eq!(
                    ivk.try_decrypt_deferred(output),
                    ivk.try_decrypt(output),
                    "index {j}, {what}, {who}"
                );
            }
        }
        assert_eq!(
            s.recipient.try_decrypt_deferred(&s.output).unwrap().note,
            s.note
        );
    }
}

/// The case the draft's requirements exist to hide: authenticated decryption succeeds and
/// the Xiphos ciphertext is not valid for the diversifier in the note. In this order the
/// trial ends at Xiphos, exactly where a failed authenticated decryption ends, and the note
/// checks never run.
#[test]
fn closure_success_with_an_invalid_ciphertext_ends_at_xiphos() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let honest = ivk.receiver_at(0u32);
    let mixed = HybridReceiver::from_parts(*honest.address(), *ivk.receiver_at(1u32).pk_x());
    let note = note(&mixed, 5, 0);
    let cv = cv(5);
    let output = HybridOutput::assemble(
        &note,
        &cv,
        encrypt_note(&note, &memo(0), &mixed, &[0x77u8; 32]).unwrap(),
        encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]),
    );

    // Rejected at the release point...
    let released: Option<AcceptedPlaintext> = ivk.decap_note(&output).unwrap().into();
    assert!(released.is_none());
    // ...as is an output whose authenticated decryption fails.
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let released: Option<AcceptedPlaintext> = stranger.decap_note(&output).unwrap().into();
    assert!(released.is_none());
}

/// What this order makes visible instead: a note check that fails *after* Xiphos accepted.
/// It takes an honestly made `ct^X` and an authentic `C^enc`, with an output that the note
/// inside does not match. Here the commitment field of the output is someone else's.
#[test]
fn a_note_check_can_fail_after_xiphos_accepted() {
    let s = scenario(0);
    let mut output = s.output.clone();
    output.cmx = scenario(1).output.cmx;

    let released: Option<AcceptedPlaintext> = s.recipient.decap_note(&output).unwrap().into();
    let accepted = released.expect("authentic C^enc and an honest ct^X: Xiphos accepts");
    assert!(accepted.check_note(&s.recipient, &output).is_none());

    // Both orders reject the output as a whole.
    assert!(s.recipient.try_decrypt_deferred(&output).is_none());
    assert!(s.recipient.try_decrypt(&output).is_none());

    // Control: with the right commitment the same steps give the note.
    let released: Option<AcceptedPlaintext> = s.recipient.decap_note(&s.output).unwrap().into();
    let note = released.unwrap().check_note(&s.recipient, &s.output);
    assert_eq!(note.unwrap().note, s.note);
}

/// Outputs that are invalid on public data are rejected before any secret is used, in both
/// orders (F:340).
#[test]
fn publicly_invalid_outputs() {
    let s = scenario(0);
    let mut o = s.output.clone();
    o.ephemeral_key = [0xff; 32];
    assert!(s.recipient.decap_note(&o).is_none());
    let mut o = s.output.clone();
    o.nf_old = [0xff; 32];
    assert!(s.recipient.decap_note(&o).is_none());
    assert!(s.recipient.try_decrypt(&o).is_none());
}
