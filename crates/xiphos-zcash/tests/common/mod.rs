//! Fixtures shared by the integration tests.
//!
//! Every key here is derived from a fixed, public byte pattern. They are test inputs, not
//! secrets, and control no funds on any network.

#![allow(dead_code)]

use orchard::{
    Note,
    keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendingKey},
    note::{NoteVersion, RandomSeed, Rho},
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};
use xiphos_zcash::{
    HybridIvk, HybridOutput, HybridReceiver, MEMO_SIZE, encrypt_note, encrypt_outgoing,
};

/// The full viewing key of test account `n`.
pub fn fvk(n: u8) -> FullViewingKey {
    // Not every 32-byte string is an Orchard spending key; these patterns are.
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([n; 32]))
        .expect("test pattern is a valid spending key");
    FullViewingKey::from(&sk)
}

/// A memo that is different for every `tag` and fills all 512 bytes.
pub fn memo(tag: u8) -> [u8; MEMO_SIZE] {
    core::array::from_fn(|i| tag ^ (i as u8).wrapping_mul(31))
}

/// An Ironwood note of `value` zatoshi to `receiver`. `tag` varies `ρ` and `rseed`.
pub fn note(receiver: &HybridReceiver, value: u64, tag: u8) -> Note {
    // ρ and rseed must encode field elements; a zero top byte guarantees that.
    let mut rho_bytes = [tag; 32];
    rho_bytes[31] = 0;
    let rho = Option::<Rho>::from(Rho::from_bytes(&rho_bytes)).expect("canonical");
    // Not every rseed gives a valid note; step the first byte until one does.
    for seed in 0u8..=255 {
        let mut rseed_bytes = [tag.wrapping_add(1); 32];
        rseed_bytes[0] = seed;
        let candidate = Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed_bytes, &rho))
            .and_then(|rseed| {
                Option::<Note>::from(Note::from_parts(
                    *receiver.address(),
                    NoteValue::from_raw(value),
                    rho,
                    rseed,
                    NoteVersion::V3,
                ))
            });
        if let Some(note) = candidate {
            return note;
        }
    }
    panic!("no valid rseed among 256 candidates");
}

/// A value commitment for an action that creates a note of `value`. Only `PRF^ock` reads it.
pub fn cv(value: u64) -> ValueCommitment {
    let mut rcv = [0x11u8; 32];
    rcv[31] = 0;
    let rcv = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes(rcv))
        .expect("canonical");
    ValueCommitment::derive(NoteValue::from_raw(0) - NoteValue::from_raw(value), rcv)
}

/// One payment, with everything the tests need to look at it from each side.
pub struct Scenario {
    pub sender_ovk: OutgoingViewingKey,
    pub recipient: HybridIvk,
    pub receiver: HybridReceiver,
    pub note: Note,
    pub memo: [u8; MEMO_SIZE],
    pub m: [u8; 32],
    pub cv: ValueCommitment,
    pub output: HybridOutput,
}

/// Account 9 sends 50,000 zatoshi to account 7's external receiver at index `j`.
pub fn scenario(j: u32) -> Scenario {
    let sender_ovk = fvk(9).to_ovk(Scope::External);
    let recipient = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let receiver = recipient.receiver_at(j);
    let note = note(&receiver, 50_000, j as u8);
    let memo = memo(j as u8);
    let m = [0x5au8 ^ j as u8; 32];
    let cv = cv(50_000);
    let ciphertext = encrypt_note(&note, &memo, &receiver, &m).expect("encrypts");
    let out_ciphertext = encrypt_outgoing(&note, &sender_ovk, &cv);
    let output = HybridOutput::assemble(&note, &cv, ciphertext, out_ciphertext);
    Scenario {
        sender_ovk,
        recipient,
        receiver,
        note,
        memo,
        m,
        cv,
        output,
    }
}
