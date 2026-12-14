//! Differential check of the two orders of hybrid note decryption: the drafted one
//! (`HybridIvk::try_decrypt`) and the experimental deferred one (`xiphos_zcash::deferred`,
//! **not part of the draft**). On every generated output both must give the same answer.
//!
//! The outputs are generated deterministically from a fixed seed, in two families:
//!
//! * **modified honest outputs** — one to three random changes to the fields of an honest
//!   output (bytes of `C^enc` and its tag, `ephemeralKey`, `ct^X`, `cmx`, `nf_old`, or a field
//!   taken from another output), scanned with the owner's key, a stranger's, or the owner's
//!   other scope;
//! * **outputs no honest sender makes** — a note plaintext, possibly modified, sealed under
//!   the key that goes with a Xiphos ciphertext of the sender's choosing: an honest one, one
//!   for another diversifier of the recipient (FINDINGS F-04), one for someone else's key, a
//!   PKE encryption with randomness not derived from the message, or an honest ciphertext
//!   with one bit changed (FINDINGS F-02).
//!
//! The second family is what makes the check worth running: it reaches the cases where the
//! authenticated decryption succeeds and something later fails, which random changes to an
//! honest output almost never do.
//!
//! **Agreement here is functional: the two orders compute the same function on these
//! inputs. It says nothing about what either order reveals while computing it.**
//!
//! The number of cases is `XIPHOS_DIFF_CASES` (default: sized for a debug build inside
//! `make check`). `make diff-orders` runs a long release-mode pass.

mod common;

use common::{cv, fvk, memo};
use orchard::{
    Note,
    keys::Scope,
    note::{NoteVersion, RandomSeed, Rho},
    value::NoteValue,
};
use xiphos::unchecked;
use xiphos_zcash::{
    CT_X_SIZE, DecryptedNote, ENC_CIPHERTEXT_SIZE, HybridIvk, HybridOutput, HybridReceiver,
    NoteCiphertext, deferred::AcceptedPlaintext, encrypt_note, encrypt_outgoing_unrecoverable,
    note_plaintext, seal_plaintext_unchecked,
};

/// Cases when `XIPHOS_DIFF_CASES` is not set: a few seconds in a debug build.
const DEFAULT_CASES: u64 = 1_000;
const SEED: u64 = 0x5869_7068_6f73_3736;

/// SplitMix64: small, well known, and enough for choosing test cases.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next() as u8)
    }
    fn flip_bit(&mut self, bytes: &mut [u8]) {
        let bit = self.below(bytes.len() * 8);
        bytes[bit / 8] ^= 1 << (bit % 8);
    }
}

/// One honest payment to the owner and everything needed to make variants of it.
struct Payment {
    receiver: HybridReceiver,
    note: Note,
    memo: [u8; 512],
    m: [u8; 32],
    output: HybridOutput,
}

fn payment(owner: &HybridIvk, j: u32) -> Payment {
    let receiver = owner.receiver_at(j);
    let note = common::note(&receiver, 1_000 + u64::from(j), j as u8);
    let memo = memo(j as u8);
    let m = [0x30 ^ j as u8; 32];
    let ciphertext = encrypt_note(&note, &memo, &receiver, &m).expect("encrypts");
    let output = HybridOutput::assemble(
        &note,
        &cv(1_000),
        ciphertext,
        encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]),
    );
    Payment {
        receiver,
        note,
        memo,
        m,
        output,
    }
}

/// Where the deferred order stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// Rejected on public data, before any secret was used.
    Public,
    /// Rejected by Xiphos: the authenticated decryption failed, or it succeeded and the
    /// re-encryption check failed. The two are not distinguishable from outside, by design.
    Xiphos,
    /// Xiphos accepted, and a note check failed afterwards.
    NoteCheck,
    /// A note was returned.
    Note,
}

/// The deferred order, step by step, reporting where it stopped.
fn deferred(ivk: &HybridIvk, output: &HybridOutput) -> (Option<DecryptedNote>, Stage) {
    let Some(released) = ivk.decap_note(output) else {
        return (None, Stage::Public);
    };
    let Some(accepted) = Option::<AcceptedPlaintext>::from(released) else {
        return (None, Stage::Xiphos);
    };
    match accepted.check_note(ivk, output) {
        Some(note) => (Some(note), Stage::Note),
        None => (None, Stage::NoteCheck),
    }
}

/// A modified honest output.
fn modified(rng: &mut Rng, payments: &[Payment]) -> HybridOutput {
    let base = &payments[rng.below(payments.len())];
    let other = &payments[rng.below(payments.len())];
    let mut o = base.output.clone();
    for _ in 0..1 + rng.below(3) {
        match rng.below(12) {
            0 => rng.flip_bit(&mut o.enc_ciphertext[..52]),
            1 => rng.flip_bit(&mut o.enc_ciphertext[52..564]),
            2 => rng.flip_bit(&mut o.enc_ciphertext[564..]),
            3 => rng.flip_bit(&mut o.ephemeral_key),
            4 => o.ephemeral_key = other.output.ephemeral_key,
            5 => rng.flip_bit(&mut o.ct_x),
            6 => o.ct_x = other.output.ct_x,
            7 => rng.flip_bit(&mut o.cmx),
            8 => o.cmx = other.output.cmx,
            9 => rng.flip_bit(&mut o.nf_old),
            10 => o.nf_old = other.output.nf_old,
            _ => o.enc_ciphertext = other.output.enc_ciphertext,
        }
    }
    o
}

/// An output no honest sender makes: see the module documentation.
fn crafted(
    rng: &mut Rng,
    payments: &[Payment],
    owner: &HybridIvk,
    stranger: &HybridIvk,
) -> HybridOutput {
    let p = &payments[rng.below(payments.len())];

    // The Xiphos ciphertext and the shared secret that goes with it.
    let (ss_x, ct_x) = match rng.below(6) {
        // Honest, for the diversifier of the note.
        0 | 1 => xiphos::encap(&p.m, p.receiver.pk_x()),
        // For another diversifier of the same recipient.
        2 => {
            let j = 100 + rng.below(4) as u32;
            xiphos::encap(&p.m, owner.receiver_at(j).pk_x())
        }
        // For someone else's key.
        3 => xiphos::encap(&p.m, stranger.receiver_at(0u32).pk_x()),
        // Encrypts the message to the right key with randomness not derived from it.
        4 => {
            let ct = unchecked::pke_encrypt(&rng.bytes(), p.receiver.pk_x(), &p.m);
            (unchecked::shared_key(&p.m, &ct), ct)
        }
        // An honest ciphertext with one bit changed, and the key the sender derives for it.
        _ => {
            let (_, mut ct) = xiphos::encap(&p.m, p.receiver.pk_x());
            rng.flip_bit(&mut ct);
            (unchecked::shared_key(&p.m, &ct), ct)
        }
    };

    // The note plaintext, as it is or modified.
    let mut plaintext = note_plaintext(&p.note, &p.memo);
    match rng.below(8) {
        0 => plaintext[0] = rng.next() as u8,      // lead byte
        1 => rng.flip_bit(&mut plaintext[1..12]),  // diversifier
        2 => rng.flip_bit(&mut plaintext[12..20]), // value
        3 => rng.flip_bit(&mut plaintext[20..52]), // rseed
        4 => rng.flip_bit(&mut plaintext[52..]),   // memo
        _ => {}
    }

    let (ephemeral_key, enc_ciphertext) = seal_plaintext_unchecked(&p.note, &plaintext, &ss_x);
    let mut o = HybridOutput::assemble(
        &p.note,
        &cv(1_000),
        NoteCiphertext {
            ephemeral_key,
            ct_x,
            enc_ciphertext,
        },
        encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]),
    );
    // Sometimes the public fields do not match the note either.
    match rng.below(10) {
        0 => rng.flip_bit(&mut o.cmx),
        1 => rng.flip_bit(&mut o.nf_old),
        _ => {}
    }
    o
}

#[test]
fn drafted_and_deferred_orders_agree() {
    let cases: u64 = std::env::var("XIPHOS_DIFF_CASES")
        .ok()
        .map(|v| v.parse().expect("XIPHOS_DIFF_CASES is a number"))
        .unwrap_or(DEFAULT_CASES);

    let owner = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let owner_internal = HybridIvk::from_fvk(&fvk(7), Scope::Internal);
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let payments: Vec<Payment> = (0..6).map(|j| payment(&owner, j)).collect();

    let mut rng = Rng(SEED);
    let mut stages = [0u64; 4];
    let mut crafted_cases = 0u64;

    for case in 0..cases {
        // One case in four is a crafted output; the rest are modified honest ones.
        let is_crafted = rng.below(4) == 0;
        let output = if is_crafted {
            crafted_cases += 1;
            crafted(&mut rng, &payments, &owner, &stranger)
        } else {
            modified(&mut rng, &payments)
        };
        let ivk = match rng.below(if is_crafted { 8 } else { 3 }) {
            1 => &stranger,
            2 => &owner_internal,
            _ => &owner,
        };

        let drafted = ivk.try_decrypt(&output);
        let (deferred, stage) = deferred(ivk, &output);
        assert_eq!(
            drafted, deferred,
            "case {case} (seed {SEED:#x}): the two orders disagree; the deferred order \
             stopped at {stage:?}"
        );
        // The convenience function is the composition that was just run by hand.
        if case.is_multiple_of(64) {
            assert_eq!(ivk.try_decrypt_deferred(&output), deferred, "case {case}");
        }
        stages[stage as usize] += 1;
    }

    println!(
        "diff-orders: {cases} cases ({crafted_cases} crafted), 0 differences; deferred order \
         stopped at: public data {}, Xiphos {}, note check after acceptance {}, note returned {}",
        stages[Stage::Public as usize],
        stages[Stage::Xiphos as usize],
        stages[Stage::NoteCheck as usize],
        stages[Stage::Note as usize],
    );

    // A run that never left the trivial path would prove nothing.
    if cases >= 1_000 {
        for stage in [Stage::Public, Stage::Xiphos, Stage::NoteCheck, Stage::Note] {
            assert!(
                stages[stage as usize] > 0,
                "no case stopped at {stage:?}: the generator does not cover it"
            );
        }
    }
}

/// The generator is deterministic: the same seed gives the same first outputs.
#[test]
fn generator_is_deterministic() {
    let owner = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let payments: Vec<Payment> = (0..3).map(|j| payment(&owner, j)).collect();
    let run = || {
        let mut rng = Rng(SEED);
        (0..8)
            .map(|i| {
                let o = if i % 2 == 0 {
                    modified(&mut rng, &payments)
                } else {
                    crafted(&mut rng, &payments, &owner, &stranger)
                };
                (o.ct_x, o.enc_ciphertext, o.ephemeral_key, o.cmx, o.nf_old)
            })
            .collect::<Vec<_>>()
    };
    assert!(run() == run());
    assert_eq!(CT_X_SIZE + ENC_CIPHERTEXT_SIZE, 1668);
}

/// A second, unrelated use of the note constructor keeps the imports honest and checks the
/// one property the crafted family relies on: a note of the same receiver, value, ρ and
/// rseed is the same note.
#[test]
fn notes_are_functions_of_their_fields() {
    let owner = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let p = payment(&owner, 0);
    let rho = Option::<Rho>::from(Rho::from_bytes(&p.output.nf_old)).unwrap();
    let rseed =
        Option::<RandomSeed>::from(RandomSeed::from_bytes(*p.note.rseed().as_bytes(), &rho))
            .unwrap();
    let again = Option::<Note>::from(Note::from_parts(
        *p.receiver.address(),
        NoteValue::from_raw(p.note.value().inner()),
        rho,
        rseed,
        NoteVersion::V3,
    ))
    .unwrap();
    assert_eq!(again, p.note);
}
