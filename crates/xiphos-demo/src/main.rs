//! `make demo`: the prototype in five steps, each one checked as it is printed.
//!
//! Nothing here touches a network or a chain. The draft this repository implements has no
//! assigned typecodes, bundle variant or activation, so there is nothing to submit a
//! transaction to; what can be shown is the cryptography working on data shaped like the
//! draft says. Every key is derived from a fixed, public byte pattern: they are test inputs,
//! not secrets, and control no funds on any network.
//!
//! The process exits with a failure status if any check does not hold.

use std::{
    hint::black_box,
    process::ExitCode,
    time::{Duration, Instant},
};

use orchard::{
    Note,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{NoteVersion, RandomSeed, Rho},
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};
use xiphos::params::DIVERSIFIER_SIZE;
use xiphos_zcash::{
    CT_X_SIZE, FailureWork, HybridIvk, HybridOutput, HybridReceiver, NoteCiphertext,
    baseline::kdf_orchard,
    deferred::sym_decrypt_select,
    encrypt_note, encrypt_outgoing, note_plaintext,
    ovk::{
        EXTENDED_OUT_CIPHERTEXT_SIZE, encrypt_outgoing_with_m, open_out_ciphertext,
        recover_extended, recover_with_pkd_esk_and_m,
    },
    seal_plaintext_unchecked,
    ua::{decode_hybrid_only, encode_hybrid_only},
};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

const VALUE: u64 = 50_000;

/// Counts checks and remembers whether any failed.
struct Checks {
    passed: u32,
    failed: u32,
}

impl Checks {
    fn check(&mut self, holds: bool, what: &str) {
        if holds {
            self.passed += 1;
            println!("  ok    {what}");
        } else {
            self.failed += 1;
            println!("  FAIL  {what}");
        }
    }
}

/// The full viewing key of test account `n`: spending-key bytes are `n` repeated 32 times.
fn fvk(n: u8) -> FullViewingKey {
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([n; 32]))
        .expect("the test pattern is a valid spending key");
    FullViewingKey::from(&sk)
}

fn test_note(receiver: &HybridReceiver) -> Note {
    let rho = Option::<Rho>::from(Rho::from_bytes(&[5u8; 32])).expect("canonical");
    (0u8..=255)
        .find_map(|i| {
            let mut rseed = [0x33u8; 32];
            rseed[0] = i;
            Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed, &rho)).and_then(|rseed| {
                Option::<Note>::from(Note::from_parts(
                    *receiver.address(),
                    NoteValue::from_raw(VALUE),
                    rho,
                    rseed,
                    NoteVersion::V3,
                ))
            })
        })
        .expect("a valid note")
}

fn shorten(s: &str) -> String {
    format!("{}...{}", &s[..14], &s[s.len() - 6..])
}

fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Median time of one call, in microseconds: batches of calls for about `budget` in total.
fn quick_time(budget: Duration, mut f: impl FnMut()) -> (f64, u32) {
    f();
    let start = Instant::now();
    f();
    let one = start.elapsed().max(Duration::from_nanos(100));
    let per_batch = ((budget.as_secs_f64() / 7.0 / one.as_secs_f64()) as u32).clamp(1, 2_000);
    let mut batches: Vec<f64> = (0..7)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..per_batch {
                f();
            }
            start.elapsed().as_secs_f64() * 1e6 / f64::from(per_batch)
        })
        .collect();
    batches.sort_by(f64::total_cmp);
    (batches[3], per_batch * 7)
}

fn main() -> ExitCode {
    let mut c = Checks {
        passed: 0,
        failed: 0,
    };

    println!("Xiphos and hybrid Orchard note encryption: the prototype in five steps");
    println!(
        "Draft: zcash/zips pull request #1499 at {}. No network, no chain, no funds.",
        &xiphos::SPEC_COMMIT[..8]
    );
    println!("All keys come from fixed public byte patterns (test accounts 7, 8 and 9).");

    // Account 9 pays account 7; account 8 is a stranger.
    let owner_fvk = fvk(7);
    let owner = HybridIvk::from_fvk(&owner_fvk, Scope::External);
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let sender_ovk = fvk(9).to_ovk(Scope::External);
    let receiver = owner.receiver_at(0u32);

    // ------------------------------------------------------------------ 1
    println!("\n[1/5] Addresses (ZIP 316 containers from the zcash_address crate)");
    let hybrid_ua = encode_hybrid_only(&receiver, NetworkType::Main).expect("encodes");
    let raw_orchard = owner_fvk
        .address_at(0u32, Scope::External)
        .to_raw_address_bytes();
    let orchard_ua = unified::Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Orchard(raw_orchard))],
    )
    .expect("valid item")
    .encode(&NetworkType::Main);
    println!(
        "  hybrid-only Unified Address    {}   {} characters",
        shorten(&hybrid_ua),
        thousands(hybrid_ua.len())
    );
    println!(
        "  Orchard-only Unified Address   {}   {} characters",
        shorten(&orchard_ua),
        thousands(orchard_ua.len())
    );
    c.check(
        decode_hybrid_only(&hybrid_ua) == Ok((NetworkType::Main, receiver.clone())),
        "the hybrid address decodes back to the same 1,035-byte receiver",
    );
    c.check(
        hybrid_ua.len() > 10 * orchard_ua.len(),
        "it is more than ten times as long as today's (FINDINGS F-08)",
    );

    // ------------------------------------------------------------------ 2
    println!("\n[2/5] Encrypt a note to that address, then scan for it");
    let note = test_note(&receiver);
    let memo = [0x4du8; 512];
    let m = [0x5au8; 32];
    let cv = ValueCommitment::derive(
        NoteValue::from_raw(0) - NoteValue::from_raw(VALUE),
        Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([1u8; 32]))
            .expect("canonical"),
    );
    let ciphertext = encrypt_note(&note, &memo, &receiver, &m).expect("encrypts");
    let output = HybridOutput::assemble(
        &note,
        &cv,
        ciphertext,
        encrypt_outgoing(&note, &sender_ovk, &cv),
    );
    println!(
        "  Ironwood note of {} zatoshi with a 512-byte memo; the output carries a {}-byte ct_x",
        thousands(VALUE as usize),
        thousands(CT_X_SIZE)
    );
    let found = owner.try_decrypt(&output);
    c.check(
        found.as_ref().is_some_and(|d| {
            d.note == note && d.memo == memo && d.recipient == *receiver.address()
        }),
        "the owner's incoming viewing key finds it: value, memo and address match",
    );
    c.check(
        stranger.try_decrypt(&output).is_none(),
        "another account's key finds nothing",
    );

    // ------------------------------------------------------------------ 3
    println!("\n[3/5] The sender looks at its own payment with the outgoing viewing key (F-03)");
    let opened = open_out_ciphertext(&sender_ovk, &output);
    c.check(
        opened.is_some(),
        "as drafted: the key opens C^out and gets pk_d and esk, as it does today",
    );
    let opened = opened.expect("checked above");
    let conventional_key = kdf_orchard(&opened.enc32_shared_secret, &output.ephemeral_key);
    let (authentic, _) = sym_decrypt_select::<564>(
        &conventional_key,
        output.enc_ciphertext[..564].try_into().expect("564 bytes"),
        output.enc_ciphertext[564..].try_into().expect("16 bytes"),
    );
    c.check(
        !bool::from(authentic),
        "as drafted: that does not open the note; its key also needs the Xiphos secret",
    );
    let extended: [u8; EXTENDED_OUT_CIPHERTEXT_SIZE] =
        encrypt_outgoing_with_m(&note, &sender_ovk, &cv, &m);
    c.check(
        recover_extended(&sender_ovk, &output, &extended).is_some_and(|d| d.note == note),
        "EXPERIMENT, not in the draft: with m added to C^out (+32 bytes) the key recovers it",
    );

    // ------------------------------------------------------------------ 4
    println!("\n[4/5] An output whose decryption succeeds and which Xiphos rejects (F-02)");
    println!(
        "  the sender flips one bit of ct_x and seals the note under the key that goes with it"
    );
    let mut bad_ct_x = output.ct_x;
    bad_ct_x[CT_X_SIZE - 1] ^= 1;
    let sender_key = xiphos::unchecked::shared_key(&m, &bad_ct_x);
    let (ephemeral_key, enc_ciphertext) =
        seal_plaintext_unchecked(&note, &note_plaintext(&note, &memo), &sender_key);
    let bad = HybridOutput::assemble(
        &note,
        &cv,
        NoteCiphertext {
            ephemeral_key,
            ct_x: bad_ct_x,
            enc_ciphertext,
        },
        encrypt_outgoing(&note, &sender_ovk, &cv),
    );
    // What Xiphos hands to the closure, observed with a closure that only looks.
    let mut handed = [0u8; 32];
    let sk_x = xiphos::SecretKey::from_bytes(owner.ivk_x());
    let diversifier: [u8; DIVERSIFIER_SIZE] = *receiver.address().diversifier().as_array();
    let accepted: Option<()> = sk_x
        .decap(&bad_ct_x, |ss| {
            handed = *ss;
            xiphos::ClosureOutput {
                ok: subtle::Choice::from(1),
                diversifier,
                value: (),
            }
        })
        .into();
    c.check(
        handed == sender_key,
        "the closure is handed exactly the key the sender used",
    );
    c.check(
        recover_with_pkd_esk_and_m(&bad, &opened.op, &m).is_some_and(|d| d.note == note),
        "under that key the note is authentic and complete",
    );
    c.check(
        accepted.is_none() && owner.try_decrypt(&bad).is_none(),
        "Xiphos rejects it after the closure succeeded: the wallet sees no payment",
    );
    c.check(
        owner.try_decrypt_deferred(&bad).is_none(),
        "EXPERIMENT, not in the draft: the deferred order rejects it as well",
    );

    // ------------------------------------------------------------------ 5
    println!("\n[5/5] What a trial decryption that fails costs (quick estimate, this machine)");
    let budget = Duration::from_millis(350);
    let (today, n1) = quick_time(budget, || {
        black_box(stranger.try_decrypt_conventional(black_box(&output)));
    });
    let (drafted, n2) = quick_time(budget, || {
        black_box(stranger.try_decrypt_with(black_box(&output), FailureWork::DummyWork));
    });
    let (deferred, n3) = quick_time(budget, || {
        black_box(stranger.try_decrypt_deferred(black_box(&output)));
    });
    println!("  today: a conventional output, this repository's code {today:>8.0} us");
    println!(
        "  as drafted, failing closure does the remaining steps {drafted:>8.0} us   {:>5.1} x",
        drafted / today
    );
    println!(
        "  EXPERIMENT, not in the draft: note checks deferred   {deferred:>8.0} us   {:>5.1} x",
        deferred / today
    );
    println!(
        "  ({} build, one thread, {n1}/{n2}/{n3} calls; exact numbers: docs/measurements/TABLE.md)",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    c.check(
        stranger.dummy_work_is_complete(&output) && drafted > today,
        "the drafted failure path did its full work and costs more than today's",
    );

    println!();
    if c.failed == 0 {
        println!("All 5 steps passed ({} checks).", c.passed);
        ExitCode::SUCCESS
    } else {
        println!("{} of {} checks FAILED.", c.failed, c.passed + c.failed);
        ExitCode::FAILURE
    }
}
