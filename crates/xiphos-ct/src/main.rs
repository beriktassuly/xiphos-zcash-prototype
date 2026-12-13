//! Constant-time harness for Xiphos-768 and for hybrid note decryption.
//!
//! Run it through `scripts/ct-xiphos.sh`, which builds it, runs every check under Valgrind's
//! Memcheck in its own process and summarises the logs. Each check tags its secret inputs
//! with [`xiphos_ct::classify`], runs one operation and declassifies the outputs. Anything
//! Memcheck reports in between is a branch or a memory access that depended on a secret.
//!
//! There are two groups, with different expectations.
//!
//! * `xiphos/*` — key derivation, encapsulation and decapsulation of this repository's
//!   Xiphos implementation, with a closure that is itself constant-time. **Expected clean**;
//!   a report here fails the run.
//! * `note/*` and `classical/*` — trial decryption of notes through `orchard` and
//!   `zcash_note_encryption`, which were not written to hide whether a trial succeeds.
//!   **Reports are expected**; the run records where they are. `classical/*` is conventional
//!   Ironwood scanning with the same harness, as the baseline to compare against.
//!
//! * `deferred/*` — the experimental order of `xiphos_zcash::deferred`, which is **not part
//!   of the draft**: the closure is only KDF, an authenticated decryption that selects
//!   instead of branching, and the diversifier; the note checks run after Xiphos accepted.
//!   Up to the release of the outcome it is **expected clean**, for a failed trial, for a
//!   trial whose closure succeeds and which Xiphos rejects, and for an accepted one. The note
//!   checks after acceptance are recorded.
//!
//! Inputs are fixed, so a report reproduces exactly.

use std::{hint::black_box, process::ExitCode};

use orchard::{
    Note,
    keys::{FullViewingKey, IncomingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::{
        CompactAction, CompactNoteCiphertextBytes, IronwoodDomain, NoteBytesData,
        NoteCiphertextBytes,
    },
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};
use subtle::{ConstantTimeEq, CtOption};
use xiphos::{ClosureOutput, SecretKey, params::CT_SIZE, unchecked};
use xiphos_ct::{built_with_valgrind, classify, declassify, under_valgrind, unreported};
use xiphos_zcash::{
    FailureWork, HybridIvk, HybridOutput, HybridReceiver, encrypt_note,
    encrypt_outgoing_unrecoverable,
};
use zcash_note_encryption::{
    EphemeralKeyBytes, NoteEncryption, ShieldedOutput, try_note_decryption,
};

mod summarize;

use summarize::Expect;

/// Deterministic filler. The values are public; only the tagging makes something secret.
fn fill<const N: usize>(byte: u8) -> [u8; N] {
    core::array::from_fn(|i| byte.wrapping_mul(i as u8).wrapping_add(byte))
}

// ------------------------------------------------------------------------------------------
// Group 1: Xiphos-768
// ------------------------------------------------------------------------------------------

const D: usize = 11;

/// Secret-key expansion and public-key derivation, secret in the 32-byte key.
fn xiphos_public_key() {
    for (v, d) in [(0x11u8, [0u8; D]), (0xa7, [0xff; D]), (0xfe, fill(3))] {
        let expected = SecretKey::from_bytes(&fill(v)).public_key(&d);

        let mut sk_bytes: [u8; 32] = fill(v);
        classify(&mut sk_bytes);
        let sk = SecretKey::from_bytes(black_box(&sk_bytes));
        let pk = sk.public_key(black_box(&d));
        declassify(&pk);
        declassify(&sk_bytes);
        unreported(|| drop(sk));

        assert!(pk == expected, "xiphos/public_key computed a different key");
    }
}

/// Encapsulation, secret in the encapsulation randomness.
fn xiphos_encap() {
    for (ks, rs) in [(0x11u8, 0x22u8), (0x00, 0xff), (0x5c, 0x01)] {
        let pk = SecretKey::from_bytes(&fill(ks)).public_key(&fill::<D>(ks));
        let expected = xiphos::encap(&fill(rs), &pk);

        let mut randomness: [u8; 32] = fill(rs);
        classify(&mut randomness);
        let (k, ct) = xiphos::encap(black_box(&randomness), black_box(&pk));
        declassify(&randomness);
        declassify(&k);
        declassify(&ct);

        assert!(
            (k, ct) == expected,
            "xiphos/encap computed a different result"
        );
    }
}

/// One decapsulation with the key and the ciphertext both secret, and a closure that is
/// itself constant-time: it compares the provisional key with `accept_key`.
fn decap_once(
    sk_seed: u8,
    ct: &[u8; CT_SIZE],
    accept_key: &[u8; 32],
    closure_d: [u8; D],
) -> Option<u64> {
    const MARKER: u64 = 0x0058_6970_686f_7301;

    let mut sk_bytes: [u8; 32] = fill(sk_seed);
    classify(&mut sk_bytes);
    let sk = SecretKey::from_bytes(black_box(&sk_bytes));
    let mut ct = *ct;
    classify(&mut ct);

    let out: CtOption<u64> = sk.decap::<D, u64>(black_box(&ct), |k| ClosureOutput {
        ok: k.ct_eq(accept_key),
        diversifier: closure_d,
        value: MARKER,
    });

    declassify(&out);
    declassify(&ct);
    declassify(&sk_bytes);
    unreported(|| drop(sk));
    Option::from(out)
}

/// Decapsulation on every kind of input a recipient meets: accepted, closure failure on a
/// valid, a modified and an arbitrary ciphertext, and closure success followed by a failed
/// re-encryption check.
fn xiphos_decap() {
    for (ks, rs) in [(0x11u8, 0x22u8), (0x93, 0x4d)] {
        let sk = SecretKey::from_bytes(&fill(ks));
        let d: [u8; D] = fill(ks ^ 0x0f);
        let other_d: [u8; D] = fill(ks ^ 0xf0);
        let pk = sk.public_key(&d);
        let m: [u8; 32] = fill(rs);
        let (k, valid) = xiphos::encap(&m, &pk);

        let mut one_bit_off = valid;
        one_bit_off[0] ^= 1;
        let garbage: [u8; CT_SIZE] = core::array::from_fn(|i| (i as u8).wrapping_mul(31) ^ ks);
        // Encrypts `m` to the right key with randomness that is not derived from it.
        let not_fo = unchecked::pke_encrypt(&fill(rs ^ 0x77), &pk, &m);
        let not_fo_key = unchecked::shared_key(&m, &not_fo);
        let unrelated: [u8; 32] = fill(0xee);

        struct Case<'a> {
            what: &'static str,
            ct: &'a [u8; CT_SIZE],
            accept_key: &'a [u8; 32],
            closure_d: [u8; D],
            should_accept: bool,
        }
        let case = |what, ct, accept_key, closure_d, should_accept| Case {
            what,
            ct,
            accept_key,
            closure_d,
            should_accept,
        };
        let cases = [
            case("accept", &valid, &k, d, true),
            case(
                "closure fails, valid ciphertext",
                &valid,
                &unrelated,
                d,
                false,
            ),
            case(
                "closure fails, modified ciphertext",
                &one_bit_off,
                &k,
                d,
                false,
            ),
            case(
                "closure fails, arbitrary ciphertext",
                &garbage,
                &k,
                d,
                false,
            ),
            case(
                "closure succeeds, re-encryption fails",
                &not_fo,
                &not_fo_key,
                d,
                false,
            ),
            case(
                "closure succeeds, other diversifier",
                &valid,
                &k,
                other_d,
                false,
            ),
        ];
        for c in cases {
            let out = decap_once(ks, c.ct, c.accept_key, c.closure_d);
            // Compared only after declassification. This also notices a decapsulation that
            // was optimised away or broken: zero reports would otherwise look like a pass.
            assert!(
                out.is_some() == c.should_accept,
                "xiphos/decap gave the wrong answer for: {}",
                c.what
            );
        }
    }
}

/// Positive control inside Xiphos itself: the same decapsulation, with the closure typed as
/// the draft types it and inspected with an ordinary branch (`decap_with_result`). The draft
/// says that this "alone does not satisfy these requirements" (X:276-277), and Valgrind must
/// agree. If this check were silent, the clean results of `xiphos/decap` would mean nothing.
fn control_branching_closure() {
    let ks = 0x11u8;
    let d: [u8; D] = fill(ks ^ 0x0f);
    let pk = SecretKey::from_bytes(&fill(ks)).public_key(&d);
    let (k, ct) = xiphos::encap(&fill(0x22), &pk);

    let mut sk_bytes: [u8; 32] = fill(ks);
    classify(&mut sk_bytes);
    let sk = SecretKey::from_bytes(black_box(&sk_bytes));
    let out = sk.decap_with_result::<D, u64>(black_box(&ct), |provisional| {
        if *provisional == k {
            Ok((d, 1))
        } else {
            Err(xiphos::DecryptionError)
        }
    });
    unreported(|| {
        assert!(
            out.is_ok(),
            "control/branching_closure rejected a valid ciphertext"
        );
        drop(sk);
    });
}

// ------------------------------------------------------------------------------------------
// Groups 2 and 3: note trial decryption
// ------------------------------------------------------------------------------------------

fn fvk(n: u8) -> FullViewingKey {
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([n; 32]))
        .expect("pattern is a valid spending key");
    FullViewingKey::from(&sk)
}

fn note_to(receiver: &HybridReceiver) -> Note {
    let rho = Option::<Rho>::from(Rho::from_bytes(&[5u8; 32].map(|b| b & 0x3f))).expect("rho");
    (0u8..=255)
        .find_map(|i| {
            let mut rseed = [0x33u8; 32];
            rseed[0] = i;
            Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed, &rho)).and_then(|rseed| {
                Option::<Note>::from(Note::from_parts(
                    *receiver.address(),
                    NoteValue::from_raw(50_000),
                    rho,
                    rseed,
                    NoteVersion::V3,
                ))
            })
        })
        .expect("a valid note")
}

/// The output of a hybrid payment of `note_to(receiver)`.
fn hybrid_output(receiver: &HybridReceiver) -> (Note, HybridOutput) {
    let note = note_to(receiver);
    let cv = ValueCommitment::derive(
        NoteValue::from_raw(0) - NoteValue::from_raw(50_000),
        Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([1u8; 32]))
            .expect("canonical"),
    );
    let ciphertext = encrypt_note(&note, &[0x4d; 512], receiver, &[0x5a; 32]).expect("encrypts");
    let c_out = encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]);
    (note, HybridOutput::assemble(&note, &cv, ciphertext, c_out))
}

/// A hybrid incoming viewing key whose every byte, in every form it is held in, is secret.
/// Import and preparation run with reporting off: they are not the operation under test here
/// (`note/key_import` looks at them).
fn tainted_hybrid_ivk(account: u8) -> HybridIvk {
    let mut bytes = HybridIvk::from_fvk(&fvk(account), Scope::External).to_bytes();
    classify(&mut bytes);
    unreported(|| HybridIvk::from_bytes(black_box(&bytes)).expect("valid encoding"))
}

/// Runs one hybrid trial with a secret key and reports whether it accepted.
fn hybrid_trial(ivk: HybridIvk, output: &HybridOutput, failure_work: FailureWork) -> bool {
    let result = ivk.try_decrypt_with(black_box(output), failure_work);
    unreported(|| {
        let accepted = result.is_some();
        drop(ivk);
        accepted
    })
}

/// Import of a hybrid incoming viewing key from its 96-byte encoding, secret in all of it.
fn note_key_import() {
    let mut bytes = HybridIvk::from_fvk(&fvk(7), Scope::External).to_bytes();
    classify(&mut bytes);
    let ivk = HybridIvk::from_bytes(black_box(&bytes));
    unreported(|| {
        assert!(ivk.is_some(), "note/key_import rejected a valid key");
        drop(ivk);
    });
}

/// A key that does not own the output, with the closure as implemented (early exit).
fn note_trial_fail() {
    let (_, output) =
        hybrid_output(&HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32));
    let accepted = hybrid_trial(tainted_hybrid_ivk(8), &output, FailureWork::EarlyExit);
    assert!(!accepted, "note/trial_fail accepted");
}

/// A key that does not own the output, with the dummy work of the cost model.
fn note_trial_fail_dummy_work() {
    let (_, output) =
        hybrid_output(&HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32));
    let accepted = hybrid_trial(tainted_hybrid_ivk(8), &output, FailureWork::DummyWork);
    assert!(!accepted, "note/trial_fail_dummy_work accepted");
}

/// The owner's key on its own output.
fn note_trial_success() {
    let (_, output) =
        hybrid_output(&HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32));
    let accepted = hybrid_trial(tainted_hybrid_ivk(7), &output, FailureWork::EarlyExit);
    assert!(accepted, "note/trial_success rejected");
}

/// The owner's key on an output that decrypts as a note and is then rejected by Xiphos: the
/// receiver's Xiphos half belongs to another diversifier of the same owner (FINDINGS F-04).
fn note_trial_reject_after_note() {
    let owner = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let mixed = HybridReceiver::from_parts(
        *owner.receiver_at(0u32).address(),
        *owner.receiver_at(1u32).pk_x(),
    );
    let (_, output) = hybrid_output(&mixed);
    let accepted = hybrid_trial(tainted_hybrid_ivk(7), &output, FailureWork::EarlyExit);
    assert!(!accepted, "note/trial_reject_after_note accepted");
}

// ------------------------------------------------------------------------------------------
// Group 4: the experimental order of `xiphos_zcash::deferred` (not part of the draft)
// ------------------------------------------------------------------------------------------

/// Steps 1 and 2 of the experimental order — closure (KDF, selecting AEAD, diversifier) and
/// Xiphos validation — with a secret key, up to the point where the outcome is released.
/// Returns whether the trial was accepted there.
fn deferred_until_release(ivk: &HybridIvk, output: &HybridOutput) -> bool {
    let out = ivk.decap_note(black_box(output));
    // The release point: the one bit this construction is designed to reveal.
    declassify(&out);
    unreported(|| {
        let released: Option<xiphos_zcash::deferred::AcceptedPlaintext> =
            out.expect("publicly valid output").into();
        released.is_some()
    })
}

/// A key that does not own the output: authenticated decryption fails.
fn deferred_trial_fail() {
    let (_, output) =
        hybrid_output(&HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32));
    let ivk = tainted_hybrid_ivk(8);
    let accepted = deferred_until_release(&ivk, &output);
    unreported(|| drop(ivk));
    assert!(!accepted, "deferred/trial_fail accepted");
}

/// The owner's key on an output whose authenticated decryption succeeds and whose Xiphos
/// ciphertext is not valid for the diversifier in the note (FINDINGS F-02, F-04): the case
/// that must be indistinguishable from the one above.
fn deferred_trial_reject_after_closure() {
    let owner = HybridIvk::from_fvk(&fvk(7), Scope::External);
    let mixed = HybridReceiver::from_parts(
        *owner.receiver_at(0u32).address(),
        *owner.receiver_at(1u32).pk_x(),
    );
    let (_, output) = hybrid_output(&mixed);
    let ivk = tainted_hybrid_ivk(7);
    let accepted = deferred_until_release(&ivk, &output);
    unreported(|| drop(ivk));
    assert!(!accepted, "deferred/trial_reject_after_closure accepted");
}

/// The owner's key on its own output, up to the release point.
fn deferred_trial_accept() {
    let (_, output) =
        hybrid_output(&HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32));
    let ivk = tainted_hybrid_ivk(7);
    let accepted = deferred_until_release(&ivk, &output);
    unreported(|| drop(ivk));
    assert!(accepted, "deferred/trial_accept rejected");
}

/// Step 3 of the experimental order: the note checks, which run only after Xiphos accepted.
/// The key and the accepted plaintext are both secret. Reports are expected: this is
/// `orchard`'s note parsing and commitment, as in `note/trial_success`.
fn deferred_note_checks_after_accept() {
    let (_, output) =
        hybrid_output(&HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32));
    let ivk = tainted_hybrid_ivk(7);
    let mut accepted = unreported(|| {
        let out = ivk.decap_note(&output).expect("publicly valid output");
        declassify(&out);
        Option::<xiphos_zcash::deferred::AcceptedPlaintext>::from(out).expect("accepted")
    });
    classify(accepted.as_mut_bytes());

    let note = accepted.check_note(&ivk, black_box(&output));
    unreported(|| {
        assert!(note.is_some(), "deferred/note_checks_after_accept rejected");
        drop(accepted);
        drop(ivk);
    });
}

/// A conventional view of an output, for `zcash_note_encryption`.
struct Conventional {
    ephemeral_key: [u8; 32],
    cmx: ExtractedNoteCommitment,
    enc: NoteCiphertextBytes,
    domain: IronwoodDomain,
}

impl ShieldedOutput<IronwoodDomain> for Conventional {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.ephemeral_key)
    }
    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }
    fn enc_ciphertext(&self) -> Option<&NoteCiphertextBytes> {
        Some(&self.enc)
    }
    fn enc_ciphertext_compact(&self) -> CompactNoteCiphertextBytes {
        NoteBytesData(self.enc.0[..52].try_into().expect("52 bytes"))
    }
}

/// Conventional Ironwood trial decryption, entirely `orchard` and `zcash_note_encryption`,
/// with the incoming viewing key secret. The baseline: what scanning does today.
fn classical_trial(owner_account: u8, scanning_account: u8, should_accept: bool, name: &str) {
    let owner = HybridIvk::from_fvk(&fvk(owner_account), Scope::External);
    let (note, hybrid) = hybrid_output(&owner.receiver_at(0u32));
    let enc =
        NoteEncryption::<IronwoodDomain>::new(None, note, [0x4d; 512]).encrypt_note_plaintext();
    let cmx = ExtractedNoteCommitment::from(note.commitment());
    let output = Conventional {
        ephemeral_key: hybrid.ephemeral_key,
        cmx,
        enc,
        domain: IronwoodDomain::for_compact_action(&CompactAction::from_parts(
            Option::<Nullifier>::from(Nullifier::from_bytes(&hybrid.nf_old)).expect("nf"),
            cmx,
            EphemeralKeyBytes(hybrid.ephemeral_key),
            enc.0[..52].try_into().expect("52 bytes"),
        )),
    };

    let mut ivk_bytes = fvk(scanning_account).to_ivk(Scope::External).to_bytes();
    classify(&mut ivk_bytes);
    let prepared = unreported(|| {
        Option::<IncomingViewingKey>::from(IncomingViewingKey::from_bytes(black_box(&ivk_bytes)))
            .expect("valid encoding")
            .prepare()
    });

    let result = try_note_decryption(&output.domain, &prepared, black_box(&output));
    let accepted = unreported(|| {
        let accepted = result.is_some();
        drop(prepared);
        accepted
    });
    assert!(accepted == should_accept, "{name} gave the wrong answer");
}

fn classical_trial_fail() {
    classical_trial(7, 8, false, "classical/trial_fail");
}

fn classical_trial_success() {
    classical_trial(7, 7, true, "classical/trial_success");
}

// ------------------------------------------------------------------------------------------

/// Deliberately leaky code that Valgrind must report: one secret-dependent trip count and one
/// secret-indexed load. Shaped like the negative control of the upstream harness.
fn selftest() -> u8 {
    let mut secret = [0u8; 32];
    secret[0] = 7;
    classify(&mut secret);
    let s = &secret;

    let mut acc = 0u8;
    for _ in 0..(s[0] & 7) {
        acc = acc.wrapping_add(black_box(1));
    }

    let mut table = [0u8; 256];
    for (i, e) in table.iter_mut().enumerate() {
        *e = i as u8;
    }
    acc ^= black_box(table[s[1] as usize]);

    declassify(&secret);
    black_box(acc)
}

/// One runnable check.
struct Check {
    name: &'static str,
    expect: Expect,
    run: fn(),
}

const CHECKS: &[Check] = &[
    Check {
        name: "xiphos/public_key",
        expect: Expect::Clean,
        run: xiphos_public_key,
    },
    Check {
        name: "xiphos/encap",
        expect: Expect::Clean,
        run: xiphos_encap,
    },
    Check {
        name: "xiphos/decap",
        expect: Expect::Clean,
        run: xiphos_decap,
    },
    Check {
        name: "control/branching_closure",
        expect: Expect::MustReport,
        run: control_branching_closure,
    },
    Check {
        name: "note/key_import",
        expect: Expect::Diagnostic,
        run: note_key_import,
    },
    Check {
        name: "note/trial_fail",
        expect: Expect::Diagnostic,
        run: note_trial_fail,
    },
    Check {
        name: "note/trial_fail_dummy_work",
        expect: Expect::Diagnostic,
        run: note_trial_fail_dummy_work,
    },
    Check {
        name: "note/trial_success",
        expect: Expect::Diagnostic,
        run: note_trial_success,
    },
    Check {
        name: "note/trial_reject_after_note",
        expect: Expect::Diagnostic,
        run: note_trial_reject_after_note,
    },
    Check {
        name: "deferred/trial_fail",
        expect: Expect::Clean,
        run: deferred_trial_fail,
    },
    Check {
        name: "deferred/trial_reject_after_closure",
        expect: Expect::Clean,
        run: deferred_trial_reject_after_closure,
    },
    Check {
        name: "deferred/trial_accept",
        expect: Expect::Clean,
        run: deferred_trial_accept,
    },
    Check {
        name: "deferred/note_checks_after_accept",
        expect: Expect::Diagnostic,
        run: deferred_note_checks_after_accept,
    },
    Check {
        name: "classical/trial_fail",
        expect: Expect::Diagnostic,
        run: classical_trial_fail,
    },
    Check {
        name: "classical/trial_success",
        expect: Expect::Diagnostic,
        run: classical_trial_success,
    },
];

const USAGE: &str = "\
usage: xiphos-ct list
       xiphos-ct run <check>
       xiphos-ct selftest
       xiphos-ct summarize <log-directory>

Meant to be driven by scripts/ct-xiphos.sh, which runs each check under Valgrind.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list"] => {
            for c in CHECKS {
                println!("{} {}", c.name, c.expect.label());
            }
            ExitCode::SUCCESS
        }
        ["selftest"] => {
            announce();
            println!("running selftest (Valgrind is expected to report errors here)");
            black_box(selftest());
            ExitCode::SUCCESS
        }
        ["run", name] => match CHECKS.iter().find(|c| c.name == *name) {
            Some(c) => {
                announce();
                println!("running {}", c.name);
                (c.run)();
                println!("finished {}", c.name);
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("xiphos-ct: no check named `{name}`\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        ["summarize", dir] => summarize::run(dir, CHECKS.iter().map(|c| (c.name, c.expect))),
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn announce() {
    if !built_with_valgrind() {
        eprintln!(
            "xiphos-ct: built without Valgrind's headers; tagging is a no-op and NOTHING is \
             being checked."
        );
    } else if !under_valgrind() {
        eprintln!("xiphos-ct: not running under Valgrind, so nothing is being checked.");
    }
}
