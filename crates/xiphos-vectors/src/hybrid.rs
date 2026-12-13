//! Test vectors for the hybrid Orchard construction (`vectors/hybrid-orchard.json`): `ivk^X`,
//! the 1,035-byte receiver, `KDF^XOrchard`, and hybrid Ironwood note outputs.
//!
//! Like the Xiphos vectors, these are a pure function of this file.
//!
//! # Keys in this file
//!
//! The vectors contain full viewing keys, incoming viewing keys and outgoing viewing keys.
//! They are derived from fixed labels through an Orchard spending key that is never written
//! out; they are test inputs that control nothing on any network.
//!
//! # How a note vector is meant to be used
//!
//! Decrypt `output` with `hybrid_ivk` as the draft specifies and compare with `expect`.
//!
//! | `kind` | What happens | `expect` |
//! |---|---|---|
//! | `accept` | the note decrypts and Xiphos accepts `ct_x` | `accept` |
//! | `reject` | the enclosing note decryption fails | `reject` |
//! | `reject-after-note-decrypts` | the note decrypts and passes every note check; Xiphos rejects `ct_x` | `reject` |
//!
//! For `accept` and `reject-after-note-decrypts` the output is exactly what a sender computes
//! from the listed inputs, so the vector also checks encryption.
//!
//! `extended_out_ciphertext` belongs to an experiment of this repository and **is not part of
//! the draft**: `C^out` over `pk_d || esk || m`.

use orchard::{
    Note,
    keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendingKey},
    note::{NoteVersion, RandomSeed, Rho},
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};
use serde::{Deserialize, Serialize};

use xiphos_zcash::{
    HybridIvk, HybridOutput, HybridReceiver, PROTOCOL_ID_ORCHARD, derive_ivk_x, encrypt_note,
    encrypt_outgoing, encrypt_outgoing_unrecoverable, internal_fvk_bytes, kdf_x_orchard,
    ovk::encrypt_outgoing_with_m,
};

use crate::bytes;

/// Identifies the vector format.
pub const SCHEMA: &str = "xiphos-hybrid-orchard-vectors/1";

/// `kind` of a note vector the recipient accepts.
pub const KIND_ACCEPT: &str = "accept";
/// `kind` of a note vector whose enclosing decryption fails.
pub const KIND_REJECT: &str = "reject";
/// `kind` of a note vector that decrypts as a note and is rejected by Xiphos.
pub const KIND_AFTER_NOTE: &str = "reject-after-note-decrypts";

/// The whole vector file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridFile {
    /// Format identifier, [`SCHEMA`].
    pub schema: String,
    /// The specification revision the vectors follow.
    pub spec: String,
    /// Which protocol and pool the vectors are for.
    pub pool: String,
    /// What is and is not part of the draft.
    pub note_on_extensions: String,
    /// Derivation of `ivk^X`.
    pub ivk_x: Vec<IvkXVector>,
    /// Hybrid receivers.
    pub receiver: Vec<ReceiverVector>,
    /// `KDF^XOrchard`.
    pub kdf: Vec<KdfVector>,
    /// Hybrid note outputs.
    pub note: Vec<NoteVector>,
}

/// `ivk^X = BLAKE2b-256("Zcash_XiphosIVK1", 0x01 || protocol_id || scope || raw_fvk)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IvkXVector {
    /// Unique identifier.
    pub id: String,
    /// What the vector exercises.
    pub description: String,
    /// The raw encoding of the account's (external) full viewing key.
    #[serde(with = "hex::serde")]
    pub account_fvk: Vec<u8>,
    /// `protocol_id`: 2 for Orchard.
    pub protocol_id: u8,
    /// `scope`: 0 external, 1 internal.
    pub scope: u8,
    /// The 96 bytes that are hashed: `account_fvk` for the external scope, the internal full
    /// viewing key derived from it for the internal scope.
    #[serde(with = "hex::serde")]
    pub raw_fvk: Vec<u8>,
    /// Expected `ivk^X`.
    #[serde(with = "hex::serde")]
    pub ivk_x: Vec<u8>,
    /// Expected 96-byte hybrid Orchard IVK Encoding for this key and scope.
    #[serde(with = "hex::serde")]
    pub hybrid_ivk: Vec<u8>,
}

/// A hybrid receiver derived from a hybrid IVK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverVector {
    /// Unique identifier.
    pub id: String,
    /// What the vector exercises.
    pub description: String,
    /// 96-byte hybrid Orchard IVK Encoding.
    #[serde(with = "hex::serde")]
    pub hybrid_ivk: Vec<u8>,
    /// Diversifier index.
    pub diversifier_index: u32,
    /// The 11-byte diversifier at that index.
    #[serde(with = "hex::serde")]
    pub d: Vec<u8>,
    /// Expected 1,035-byte Receiver Encoding.
    #[serde(with = "hex::serde")]
    pub receiver: Vec<u8>,
}

/// `k_enc = KDF^XOrchard(sharedSecret, ephemeralKey, ss^X)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfVector {
    /// Unique identifier.
    pub id: String,
    /// 32-byte encoding of the classical shared secret.
    #[serde(with = "hex::serde")]
    pub enc32_shared_secret: Vec<u8>,
    /// The `ephemeralKey` field.
    #[serde(with = "hex::serde")]
    pub ephemeral_key: Vec<u8>,
    /// The Xiphos shared secret.
    #[serde(with = "hex::serde")]
    pub ss_x: Vec<u8>,
    /// Expected key.
    #[serde(with = "hex::serde")]
    pub k_enc: Vec<u8>,
}

/// The public fields of an output, as hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFields {
    /// `nf^old` of the action (the note's `ρ`).
    #[serde(with = "hex::serde")]
    pub nf_old: Vec<u8>,
    /// `cv`.
    #[serde(with = "hex::serde")]
    pub cv: Vec<u8>,
    /// `cmx`.
    #[serde(with = "hex::serde")]
    pub cmx: Vec<u8>,
    /// `ephemeralKey`.
    #[serde(with = "hex::serde")]
    pub ephemeral_key: Vec<u8>,
    /// `ct_x`, 1,088 bytes.
    #[serde(with = "hex::serde")]
    pub ct_x: Vec<u8>,
    /// `encCiphertext`, 580 bytes.
    #[serde(with = "hex::serde")]
    pub enc_ciphertext: Vec<u8>,
    /// `outCiphertext`, 80 bytes, as the draft defines it.
    #[serde(with = "hex::serde")]
    pub out_ciphertext: Vec<u8>,
}

impl OutputFields {
    fn from_output(o: &HybridOutput) -> Self {
        Self {
            nf_old: o.nf_old.to_vec(),
            cv: o.cv.to_vec(),
            cmx: o.cmx.to_vec(),
            ephemeral_key: o.ephemeral_key.to_vec(),
            ct_x: o.ct_x.to_vec(),
            enc_ciphertext: o.enc_ciphertext.to_vec(),
            out_ciphertext: o.out_ciphertext.to_vec(),
        }
    }

    /// The output as the implementation reads it. Panics on a wrong field length.
    pub fn to_output(&self) -> HybridOutput {
        fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
            v.try_into().expect("output field has the expected length")
        }
        HybridOutput {
            nf_old: arr(&self.nf_old),
            cv: arr(&self.cv),
            cmx: arr(&self.cmx),
            ephemeral_key: arr(&self.ephemeral_key),
            ct_x: arr(&self.ct_x),
            enc_ciphertext: arr(&self.enc_ciphertext),
            out_ciphertext: arr(&self.out_ciphertext),
        }
    }
}

/// One hybrid note output and what its recipient must conclude.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteVector {
    /// Unique identifier.
    pub id: String,
    /// `accept`, `reject` or `reject-after-note-decrypts`.
    pub kind: String,
    /// What the vector exercises and how the output was made.
    pub description: String,
    /// The recipient's 96-byte hybrid Orchard IVK Encoding.
    #[serde(with = "hex::serde")]
    pub hybrid_ivk: Vec<u8>,
    /// The 1,035-byte receiver the sender encrypted to.
    #[serde(with = "hex::serde")]
    pub receiver: Vec<u8>,
    /// Note value in zatoshi.
    pub value: u64,
    /// The note's `rseed`.
    #[serde(with = "hex::serde")]
    pub rseed: Vec<u8>,
    /// The 512-byte memo.
    #[serde(with = "hex::serde")]
    pub memo: Vec<u8>,
    /// The Xiphos encapsulation randomness `m`.
    #[serde(with = "hex::serde")]
    pub m: Vec<u8>,
    /// The sender's outgoing viewing key.
    #[serde(with = "hex::serde")]
    pub ovk: Vec<u8>,
    /// The output.
    pub output: OutputFields,
    /// NOT PART OF THE DRAFT: 112-byte `C^out` over `pk_d || esk || m`, for the unmodified
    /// output of the same sender inputs.
    #[serde(with = "hex::serde")]
    pub extended_out_ciphertext: Vec<u8>,
    /// `accept` or `reject`.
    pub expect: String,
}

/// The full viewing key of test account `label`.
fn account(label: &str) -> FullViewingKey {
    for i in 0u32.. {
        let candidate: [u8; 32] = bytes(&format!("hybrid/sk/{label}/{i}"));
        if let Some(sk) = Option::<SpendingKey>::from(SpendingKey::from_bytes(candidate)) {
            return FullViewingKey::from(&sk);
        }
    }
    unreachable!()
}

/// An Ironwood note to `receiver`; `label` fixes `ρ` and `rseed`.
fn make_note(receiver: &HybridReceiver, value: u64, label: &str) -> Note {
    let mut rho_bytes: [u8; 32] = bytes(&format!("hybrid/rho/{label}"));
    rho_bytes[31] &= 0x0f; // a canonical field element
    let rho = Option::<Rho>::from(Rho::from_bytes(&rho_bytes)).expect("canonical");
    for i in 0u32.. {
        let rseed_bytes: [u8; 32] = bytes(&format!("hybrid/rseed/{label}/{i}"));
        let note = Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed_bytes, &rho)).and_then(
            |rseed| {
                Option::<Note>::from(Note::from_parts(
                    *receiver.address(),
                    NoteValue::from_raw(value),
                    rho,
                    rseed,
                    NoteVersion::V3,
                ))
            },
        );
        if let Some(note) = note {
            return note;
        }
    }
    unreachable!()
}

fn make_cv(value: u64, label: &str) -> ValueCommitment {
    let mut rcv: [u8; 32] = bytes(&format!("hybrid/rcv/{label}"));
    rcv[31] &= 0x0f;
    let rcv = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(rcv))
        .expect("canonical");
    ValueCommitment::derive(NoteValue::from_raw(0) - NoteValue::from_raw(value), rcv)
}

/// Sender inputs and the honest output for one payment.
struct Payment {
    note: Note,
    memo: [u8; 512],
    m: [u8; 32],
    ovk: OutgoingViewingKey,
    output: HybridOutput,
    extended: Vec<u8>,
}

fn pay(receiver: &HybridReceiver, value: u64, ovk: &OutgoingViewingKey, label: &str) -> Payment {
    let note = make_note(receiver, value, label);
    let memo: [u8; 512] = bytes(&format!("hybrid/memo/{label}"));
    let m: [u8; 32] = bytes(&format!("hybrid/m/{label}"));
    let cv = make_cv(value, label);
    let ciphertext = encrypt_note(&note, &memo, receiver, &m).expect("consistent inputs");
    let out_ciphertext = encrypt_outgoing(&note, ovk, &cv);
    let output = HybridOutput::assemble(&note, &cv, ciphertext, out_ciphertext);
    let extended = encrypt_outgoing_with_m(&note, ovk, &cv, &m).to_vec();
    Payment {
        note,
        memo,
        m,
        ovk: ovk.clone(),
        output,
        extended,
    }
}

/// Builds the complete vector file.
pub fn generate() -> HybridFile {
    let alice = account("alice");
    let bob = account("bob");
    let alice_ext = HybridIvk::from_fvk(&alice, Scope::External);
    let alice_int = HybridIvk::from_fvk(&alice, Scope::Internal);
    let bob_ext = HybridIvk::from_fvk(&bob, Scope::External);
    let bob_ovk = bob.to_ovk(Scope::External);
    let alice_ovk_internal = alice.to_ovk(Scope::Internal);

    // --- ivk^X ----------------------------------------------------------------------------
    let mut ivk_x = Vec::new();
    for (id, description, fvk, scope) in [
        (
            "ivk-x-0",
            "first account, external scope",
            &alice,
            Scope::External,
        ),
        (
            "ivk-x-1",
            "first account, internal scope: the hash is applied to the internal full viewing \
             key, with scope byte 0x01",
            &alice,
            Scope::Internal,
        ),
        (
            "ivk-x-2",
            "second account, external scope",
            &bob,
            Scope::External,
        ),
        (
            "ivk-x-3",
            "second account, internal scope",
            &bob,
            Scope::Internal,
        ),
    ] {
        let (scope_byte, raw_fvk) = match scope {
            Scope::External => (0u8, fvk.to_bytes()),
            Scope::Internal => (1u8, internal_fvk_bytes(fvk)),
        };
        let hybrid = HybridIvk::from_fvk(fvk, scope);
        let derived = derive_ivk_x(PROTOCOL_ID_ORCHARD, scope_byte, &raw_fvk);
        assert_eq!(derived, *hybrid.ivk_x());
        ivk_x.push(IvkXVector {
            id: id.into(),
            description: description.into(),
            account_fvk: fvk.to_bytes().to_vec(),
            protocol_id: PROTOCOL_ID_ORCHARD,
            scope: scope_byte,
            raw_fvk: raw_fvk.to_vec(),
            ivk_x: derived.to_vec(),
            hybrid_ivk: hybrid.to_bytes().to_vec(),
        });
    }

    // --- receivers ------------------------------------------------------------------------
    let mut receiver = Vec::new();
    for (id, description, ivk, j) in [
        (
            "receiver-0",
            "first account, external, index 0",
            &alice_ext,
            0u32,
        ),
        (
            "receiver-1",
            "first account, external, index 1",
            &alice_ext,
            1,
        ),
        (
            "receiver-2",
            "first account, external, index 2^31",
            &alice_ext,
            1 << 31,
        ),
        (
            "receiver-3",
            "first account, internal, index 0",
            &alice_int,
            0,
        ),
        (
            "receiver-4",
            "second account, external, index 0",
            &bob_ext,
            0,
        ),
    ] {
        let r = ivk.receiver_at(j);
        receiver.push(ReceiverVector {
            id: id.into(),
            description: description.into(),
            hybrid_ivk: ivk.to_bytes().to_vec(),
            diversifier_index: j,
            d: r.address().diversifier().as_array().to_vec(),
            receiver: r.to_bytes().to_vec(),
        });
    }

    // --- KDF ------------------------------------------------------------------------------
    let mut kdf = Vec::new();
    for i in 0..3 {
        let a: [u8; 32] = bytes(&format!("hybrid/kdf/secret/{i}"));
        let b: [u8; 32] = bytes(&format!("hybrid/kdf/epk/{i}"));
        let c: [u8; 32] = bytes(&format!("hybrid/kdf/ssx/{i}"));
        kdf.push(KdfVector {
            id: format!("kdf-{i}"),
            enc32_shared_secret: a.to_vec(),
            ephemeral_key: b.to_vec(),
            ss_x: c.to_vec(),
            k_enc: kdf_x_orchard(&a, &b, &c).to_vec(),
        });
    }

    // --- notes ----------------------------------------------------------------------------
    let mut note = Vec::new();
    let mut push = |id: &str,
                    kind: &str,
                    description: &str,
                    recipient: &HybridIvk,
                    to: &HybridReceiver,
                    p: &Payment,
                    output: &HybridOutput| {
        let decrypted = recipient.try_decrypt(output);
        assert_eq!(decrypted.is_some(), kind == KIND_ACCEPT, "{id}");
        if let Some(d) = &decrypted {
            assert_eq!(d.note, p.note, "{id}");
        }
        note.push(NoteVector {
            id: id.into(),
            kind: kind.into(),
            description: description.into(),
            hybrid_ivk: recipient.to_bytes().to_vec(),
            receiver: to.to_bytes().to_vec(),
            value: p.note.value().inner(),
            rseed: p.note.rseed().as_bytes().to_vec(),
            memo: p.memo.to_vec(),
            m: p.m.to_vec(),
            ovk: p.ovk.as_ref().to_vec(),
            output: OutputFields::from_output(output),
            extended_out_ciphertext: p.extended.clone(),
            expect: if kind == KIND_ACCEPT {
                "accept"
            } else {
                "reject"
            }
            .into(),
        });
    };

    let r0 = alice_ext.receiver_at(0u32);
    let r1 = alice_ext.receiver_at(1u32);
    let p0 = pay(&r0, 100_000, &bob_ovk, "0");
    push(
        "note-accept-0",
        KIND_ACCEPT,
        "payment to the first account's external receiver at index 0",
        &alice_ext,
        &r0,
        &p0,
        &p0.output,
    );
    let p1 = pay(&r1, 1, &bob_ovk, "1");
    push(
        "note-accept-1",
        KIND_ACCEPT,
        "payment of one zatoshi to the same account at index 1",
        &alice_ext,
        &r1,
        &p1,
        &p1.output,
    );
    let rc = alice_int.receiver_at(0u32);
    let p2 = pay(&rc, 0, &alice_ovk_internal, "2");
    push(
        "note-accept-2",
        KIND_ACCEPT,
        "zero-value change note to the first account's internal receiver, with the internal \
         outgoing viewing key",
        &alice_int,
        &rc,
        &p2,
        &p2.output,
    );

    push(
        "note-reject-0",
        KIND_REJECT,
        "note-accept-0 scanned with the second account's keys",
        &bob_ext,
        &r0,
        &p0,
        &p0.output,
    );
    push(
        "note-reject-1",
        KIND_REJECT,
        "note-accept-0 scanned with the first account's internal-scope keys",
        &alice_int,
        &r0,
        &p0,
        &p0.output,
    );
    let mut o = p0.output.clone();
    o.ct_x[0] ^= 0x01;
    push(
        "note-reject-2",
        KIND_REJECT,
        "note-accept-0 with bit 0 of the first byte of ct_x flipped",
        &alice_ext,
        &r0,
        &p0,
        &o,
    );
    let mut o = p0.output.clone();
    o.enc_ciphertext[579] ^= 0x01;
    push(
        "note-reject-3",
        KIND_REJECT,
        "note-accept-0 with bit 0 of the last byte of encCiphertext flipped",
        &alice_ext,
        &r0,
        &p0,
        &o,
    );
    let mut o = p0.output.clone();
    o.ct_x = p1.output.ct_x;
    push(
        "note-reject-4",
        KIND_REJECT,
        "note-accept-0 with the ct_x of note-accept-1: a valid Xiphos ciphertext for the same \
         recipient, attached to another note",
        &alice_ext,
        &r0,
        &p0,
        &o,
    );
    let mut o = p0.output.clone();
    o.out_ciphertext =
        encrypt_outgoing_unrecoverable(&bytes("hybrid/ock/random"), &bytes("hybrid/op/random"));
    push(
        "note-accept-3",
        KIND_ACCEPT,
        "note-accept-0 with an outCiphertext made without an outgoing viewing key (random ock \
         and op); the recipient is unaffected and outgoing recovery is impossible",
        &alice_ext,
        &r0,
        &p0,
        &o,
    );

    let mixed = HybridReceiver::from_parts(*r0.address(), *r1.pk_x());
    let p3 = pay(&mixed, 100_000, &bob_ovk, "0");
    assert_eq!(p3.note, p0.note);
    push(
        "note-after-decrypt-0",
        KIND_AFTER_NOTE,
        "the note, memo and m of note-accept-0 encrypted to a receiver made of the index-0 \
         payment address and the index-1 Xiphos public key of the same account: the note \
         decrypts and passes the ephemeral-key and commitment checks, and Xiphos rejects ct_x",
        &alice_ext,
        &mixed,
        &p3,
        &p3.output,
    );

    HybridFile {
        schema: SCHEMA.into(),
        spec: format!(
            "zcash/zips pull request #1499 @ {}, zips/draft-str4d-full-pq-privacy.md",
            xiphos::SPEC_COMMIT
        ),
        pool: "Orchard keys (protocol_id 0x02), Ironwood notes (lead byte 0x03), Xiphos-768 \
               with 11-byte diversifiers"
            .into(),
        note_on_extensions: "extended_out_ciphertext is an experiment of this repository and \
                             is not part of the draft. Every other field follows the draft."
            .into(),
        ivk_x,
        receiver,
        kdf,
        note,
    }
}
