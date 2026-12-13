//! Checks `vectors/hybrid-orchard.json`: the committed file is exactly what the generator
//! produces, and every vector behaves as it says, from the hex in the file alone.

use std::{fs, path::PathBuf};

use orchard::{
    Note,
    keys::OutgoingViewingKey,
    note::{NoteVersion, RandomSeed, Rho},
    value::NoteValue,
};
use xiphos_vectors::hybrid::{
    HybridFile, KIND_ACCEPT, KIND_AFTER_NOTE, KIND_REJECT, NoteVector, SCHEMA, generate,
};
use xiphos_vectors::render;
use xiphos_zcash::{
    HybridIvk, HybridReceiver, derive_ivk_x, encrypt_note, kdf_x_orchard,
    ovk::{open_out_ciphertext, recover_extended, recover_with_m},
};

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/hybrid-orchard.json")
}

fn load() -> HybridFile {
    let text = fs::read_to_string(path()).expect("vectors/hybrid-orchard.json is readable");
    serde_json::from_str(&text).expect("vectors/hybrid-orchard.json parses")
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("vector field has the expected length")
}

#[test]
fn committed_file_matches_generator() {
    let committed = fs::read_to_string(path()).expect("vectors/hybrid-orchard.json is readable");
    assert!(
        committed == render(&generate()),
        "vectors/hybrid-orchard.json is stale; regenerate it with `make vectors`"
    );
}

#[test]
fn header_and_census() {
    let file = load();
    assert_eq!(file.schema, SCHEMA);
    assert!(file.spec.contains(xiphos::SPEC_COMMIT));
    assert_eq!(file.ivk_x.len(), 4);
    assert_eq!(file.receiver.len(), 5);
    assert_eq!(file.kdf.len(), 3);
    let count = |kind: &str| file.note.iter().filter(|v| v.kind == kind).count();
    assert_eq!(count(KIND_ACCEPT), 4);
    assert_eq!(count(KIND_REJECT), 5);
    assert_eq!(count(KIND_AFTER_NOTE), 1);
    assert_eq!(file.note.len(), 10);
}

#[test]
fn ivk_x_vectors() {
    for v in load().ivk_x {
        assert_eq!(v.raw_fvk.len(), 96, "{}", v.id);
        let ivk_x = derive_ivk_x(v.protocol_id, v.scope, &arr(&v.raw_fvk));
        assert_eq!(ivk_x.as_slice(), v.ivk_x.as_slice(), "{}", v.id);
        assert_eq!(v.hybrid_ivk.len(), 96, "{}", v.id);
        assert_eq!(v.hybrid_ivk[64..], v.ivk_x[..], "{}", v.id);
        // The external scope hashes the account key itself; the internal scope does not.
        assert_eq!(v.raw_fvk == v.account_fvk, v.scope == 0, "{}", v.id);
    }
}

#[test]
fn receiver_vectors() {
    for v in load().receiver {
        let ivk = HybridIvk::from_bytes(&arr(&v.hybrid_ivk)).expect("valid IVK encoding");
        let receiver = ivk.receiver_at(v.diversifier_index);
        assert_eq!(
            receiver.to_bytes().as_slice(),
            v.receiver.as_slice(),
            "{}",
            v.id
        );
        assert_eq!(v.receiver.len(), 1035, "{}", v.id);
        assert_eq!(v.receiver[..11], v.d[..], "{}", v.id);
        assert_eq!(
            HybridReceiver::from_bytes(&v.receiver).expect("parses"),
            receiver,
            "{}",
            v.id
        );
    }
}

#[test]
fn kdf_vectors() {
    for v in load().kdf {
        let k = kdf_x_orchard(
            &arr(&v.enc32_shared_secret),
            &arr(&v.ephemeral_key),
            &arr(&v.ss_x),
        );
        assert_eq!(k.as_slice(), v.k_enc.as_slice(), "{}", v.id);
    }
}

/// The note the sender encrypted, rebuilt from the vector's fields.
fn sender_note(v: &NoteVector, receiver: &HybridReceiver) -> Note {
    let rho = Option::<Rho>::from(Rho::from_bytes(&arr(&v.output.nf_old))).expect("rho");
    let rseed =
        Option::<RandomSeed>::from(RandomSeed::from_bytes(arr(&v.rseed), &rho)).expect("rseed");
    Option::<Note>::from(Note::from_parts(
        *receiver.address(),
        NoteValue::from_raw(v.value),
        rho,
        rseed,
        NoteVersion::V3,
    ))
    .expect("note")
}

#[test]
fn note_vectors() {
    for v in load().note {
        let ivk = HybridIvk::from_bytes(&arr(&v.hybrid_ivk)).expect("valid IVK encoding");
        let receiver = HybridReceiver::from_bytes(&v.receiver).expect("valid receiver");
        let output = v.output.to_output();
        let note = sender_note(&v, &receiver);
        let memo: [u8; 512] = arr(&v.memo);
        let m: [u8; 32] = arr(&v.m);

        // Decryption.
        let decrypted = ivk.try_decrypt(&output);
        match v.kind.as_str() {
            KIND_ACCEPT => assert_eq!(v.expect, "accept", "{}", v.id),
            KIND_REJECT | KIND_AFTER_NOTE => assert_eq!(v.expect, "reject", "{}", v.id),
            other => panic!("{}: unknown kind {other}", v.id),
        }
        assert_eq!(decrypted.is_some(), v.expect == "accept", "{}", v.id);
        // The experimental order of `xiphos_zcash::deferred` (not part of the draft) must
        // give the same answer on every vector.
        assert_eq!(ivk.try_decrypt_deferred(&output), decrypted, "{}", v.id);
        if let Some(d) = decrypted {
            assert_eq!(d.note, note, "{}", v.id);
            assert_eq!(d.recipient, *receiver.address(), "{}", v.id);
            assert_eq!(d.memo, memo, "{}", v.id);
        }

        // Encryption: the sender's inputs reproduce the ciphertext, wherever the vector's
        // output is the unmodified one.
        let reproduced = encrypt_note(&note, &memo, &receiver, &m).expect("encrypts");
        let unmodified = reproduced.ct_x == output.ct_x
            && reproduced.enc_ciphertext == output.enc_ciphertext
            && reproduced.ephemeral_key == output.ephemeral_key;
        if v.kind != KIND_REJECT {
            assert!(unmodified, "{}", v.id);
        }

        // Outgoing recovery, both variants, where the output is unmodified and its
        // outCiphertext was made with the listed outgoing viewing key.
        let ovk = OutgoingViewingKey::from(arr::<32>(&v.ovk));
        let c_out_opens = open_out_ciphertext(&ovk, &output).is_some();
        if unmodified && c_out_opens {
            let via_m = recover_with_m(&ovk, &output, &m).expect("recovers given m");
            assert_eq!(via_m.note, note, "{}", v.id);
            let via_ext = recover_extended(&ovk, &output, &arr(&v.extended_out_ciphertext))
                .expect("recovers from the extended C^out");
            assert_eq!(via_ext.note, note, "{}", v.id);
            assert_eq!(via_ext.memo, memo, "{}", v.id);
        }
    }
}

/// The vector that only the Xiphos check rejects: outgoing recovery, which does not run that
/// check, recovers its note. This is the note-level counterpart of the
/// `reject-after-closure-success` vectors in `xiphos768.json`.
#[test]
fn the_after_note_vector_is_a_well_formed_note_that_xiphos_rejects() {
    let file = load();
    let v = file
        .note
        .iter()
        .find(|v| v.kind == KIND_AFTER_NOTE)
        .expect("present");
    let ivk = HybridIvk::from_bytes(&arr(&v.hybrid_ivk)).unwrap();
    let output = v.output.to_output();
    assert!(ivk.try_decrypt(&output).is_none());

    let ovk = OutgoingViewingKey::from(arr::<32>(&v.ovk));
    let recovered = recover_with_m(&ovk, &output, &arr(&v.m)).expect("a well-formed note");
    // It is addressed to an address of this very recipient.
    assert_eq!(
        recovered.recipient,
        ivk.ivk_c().address(recovered.recipient.diversifier())
    );
}
