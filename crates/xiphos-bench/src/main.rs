//! Measures single operations of Kopis-768, Xiphos-768, conventional Ironwood note encryption
//! and the draft hybrid note encryption, on fixed inputs, in one process and one build.
//!
//! ```sh
//! cargo run --locked --release -p xiphos-bench -- --json out.json
//! ```
//!
//! # Method
//!
//! Each operation is run in batches. The batch size is chosen once so that a batch takes about
//! 20 ms; then 31 batches are timed with a monotonic clock and the per-operation time of each
//! batch is recorded. The table reports the median batch, and the fastest and slowest. One
//! thread, no pinning, no frequency control: on a laptop or a shared CI runner the spread
//! between `min` and `max` is the honest error bar, and ratios between rows of the same run
//! are more trustworthy than any single row.
//!
//! # What "trial" means here
//!
//! A scanning wallet tries every output on chain with each of its viewing keys; almost all
//! trials fail. The rows named `trial_fail*` are that case: a key that does not own the
//! output.
//!
//! # Three baselines
//!
//! "A failed conventional trial" is measured three ways, because the code that computes it
//! differs and the difference is not small:
//!
//! * `ironwood/trial_fail` — `orchard` and `zcash_note_encryption`, one trial at a time.
//!   This path builds a window table for the ephemeral key and multiplies with it.
//! * `ironwood/batch_trial_fail` — the same crates through their batch interface, 64 outputs
//!   per call, per output. The batch prepares the ephemeral keys together.
//! * `baseline/trial_fail` — this repository's own classical code
//!   (`xiphos_zcash::baseline`), one trial at a time: one plain scalar multiplication.
//!
//! The hybrid rows are built on the third. So ratios to `baseline/trial_fail` show what the
//! draft adds; ratios to the other two also contain the difference between two
//! implementations of the same key agreement. The `step/` rows show where that difference
//! is.
//!
//! # The hybrid rows
//!
//! * `hybrid/trial_fail_early_exit` is the draft's construction with a closure that returns
//!   at the first failed check. The draft does not allow this (F:347-350).
//! * `hybrid/trial_fail_dummy_work` adds, after the failed check, the remaining steps of note
//!   decryption on a dummy plaintext. It models the cost of what the draft requires; it is
//!   not a constant-time implementation.
//! * `deferred/*` rows are an experiment of this repository that is **not part of the
//!   draft** (`xiphos_zcash::deferred`): the closure is only KDF, a selecting authenticated
//!   decryption and the diversifier, and the note checks run after Xiphos has accepted.

use std::{
    hint::black_box,
    process::ExitCode,
    time::{Duration, Instant},
};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Nonce};
use kopis::kem_traits::{
    Decapsulate, DecapsulationKey, Decapsulator, EncapsulationKey, KeyExport, KeyInit, TryKeyInit,
};
use kopis::kopis768::Kopis768;
use orchard::{
    Note,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::{
        CompactAction, CompactNoteCiphertextBytes, IronwoodDomain, NoteBytesData,
        NoteCiphertextBytes,
    },
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};
use serde::Serialize;
use subtle::ConstantTimeEq;
use turboshake::CTurboShake256;
use turboshake::digest::{ExtendableOutput, Update, XofReader};
use xiphos::{ClosureOutput, SecretKey};
use xiphos_zcash::{
    FailureWork, HybridIvk, HybridOutput, HybridReceiver, encrypt_note, encrypt_outgoing,
};
use xiphos_zcash::{baseline::kdf_orchard, deferred::sym_decrypt_select, kdf_x_orchard};
use zcash_note_encryption::{
    Domain, EphemeralKeyBytes, NoteEncryption, ShieldedOutput, try_note_decryption,
};

mod impact;
mod table;

const BATCHES: usize = 31;
const TARGET_BATCH: Duration = Duration::from_millis(20);

#[derive(Serialize)]
struct Row {
    name: &'static str,
    what: &'static str,
    iterations_per_batch: u64,
    batches: usize,
    median_ns: f64,
    min_ns: f64,
    max_ns: f64,
}

/// Times `op`. See the module documentation for the method.
fn measure(name: &'static str, what: &'static str, mut op: impl FnMut()) -> Row {
    // Warm up and choose the batch size.
    let mut iterations: u64 = 1;
    loop {
        let start = Instant::now();
        for _ in 0..iterations {
            op();
        }
        let elapsed = start.elapsed();
        if elapsed >= TARGET_BATCH / 2 || iterations >= 1 << 30 {
            let per_op = elapsed.as_secs_f64() / iterations as f64;
            iterations = ((TARGET_BATCH.as_secs_f64() / per_op).round() as u64).max(1);
            break;
        }
        iterations *= 2;
    }

    let mut samples: Vec<f64> = (0..BATCHES)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..iterations {
                op();
            }
            start.elapsed().as_secs_f64() * 1e9 / iterations as f64
        })
        .collect();
    samples.sort_by(|a, b| a.partial_cmp(b).expect("finite"));

    Row {
        name,
        what,
        iterations_per_batch: iterations,
        batches: BATCHES,
        median_ns: samples[BATCHES / 2],
        min_ns: samples[0],
        max_ns: samples[BATCHES - 1],
    }
}

/// Divides a row's times by `items`, for an operation that handles `items` things per call.
fn per_item(mut row: Row, items: usize) -> Row {
    let k = items as f64;
    row.median_ns /= k;
    row.min_ns /= k;
    row.max_ns /= k;
    row
}

/// The full viewing key of benchmark account `n` (a fixed public pattern, not a secret).
fn fvk(n: u8) -> FullViewingKey {
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([n; 32]))
        .expect("pattern is a valid spending key");
    FullViewingKey::from(&sk)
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

#[derive(Serialize)]
struct Derived {
    name: String,
    what: String,
    value: f64,
    unit: &'static str,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    spec: String,
    method: String,
    rows: Vec<Row>,
    derived: Vec<Derived>,
}

fn main() -> ExitCode {
    let mut json_path = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json_path = args.next(),
            "--table" => return table::print(&args.collect::<Vec<_>>()),
            "--impact" => return impact::print(&args.collect::<Vec<_>>()),
            _ => {
                eprintln!(
                    "usage: xiphos-bench [--json <path>]\n       \
                     xiphos-bench --table <measurement-directory>...\n       \
                     xiphos-bench --impact <measurement-directory>..."
                );
                return ExitCode::from(2);
            }
        }
    }

    // ---------------------------------------------------------------- fixtures
    let owner_fvk = fvk(7);
    let owner = HybridIvk::from_fvk(&owner_fvk, Scope::External);
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let receiver = owner.receiver_at(0u32);

    let rho = Option::<Rho>::from(Rho::from_bytes(&[5u8; 32].map(|b| b & 0x3f))).expect("rho");
    let note = (0u8..=255)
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
        .expect("a valid note");
    let memo = [0x4du8; 512];
    let m = [0x5au8; 32];
    let cv = ValueCommitment::derive(
        NoteValue::from_raw(0) - NoteValue::from_raw(50_000),
        Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([1u8; 32]))
            .expect("canonical"),
    );
    let ovk = fvk(9).to_ovk(Scope::External);

    let hybrid = HybridOutput::assemble(
        &note,
        &cv,
        encrypt_note(&note, &memo, &receiver, &m).expect("encrypts"),
        encrypt_outgoing(&note, &ovk, &cv),
    );

    // The same note encrypted to a receiver whose Xiphos half belongs to another diversifier
    // of the owner: it decrypts as a note and is then rejected by Xiphos (FINDINGS F-04).
    let mixed = HybridReceiver::from_parts(*receiver.address(), *owner.receiver_at(1u32).pk_x());
    let rejected_after_note = HybridOutput::assemble(
        &note,
        &cv,
        encrypt_note(&note, &memo, &mixed, &m).expect("encrypts"),
        encrypt_outgoing(&note, &ovk, &cv),
    );

    let cmx = ExtractedNoteCommitment::from(note.commitment());
    let conventional_enc =
        NoteEncryption::<IronwoodDomain>::new(None, note, memo).encrypt_note_plaintext();
    let conventional = Conventional {
        ephemeral_key: hybrid.ephemeral_key,
        cmx,
        enc: conventional_enc,
        domain: IronwoodDomain::for_compact_action(&CompactAction::from_parts(
            Option::<Nullifier>::from(Nullifier::from_bytes(&hybrid.nf_old)).expect("nf"),
            cmx,
            EphemeralKeyBytes(hybrid.ephemeral_key),
            conventional_enc.0[..52].try_into().expect("52 bytes"),
        )),
    };
    let owner_prepared = owner.ivk_c().prepare();
    let stranger_prepared = stranger.ivk_c().prepare();

    // The conventional output as this crate's own conventional decryption reads it.
    let mut conventional_as_output = hybrid.clone();
    conventional_as_output.enc_ciphertext = conventional_enc.0;

    // A batch of conventional outputs for orchard's batched scanning, which prepares the
    // ephemeral keys together and shares work that a single trial repeats.
    const BATCH: usize = 64;
    let batch: Vec<(IronwoodDomain, Conventional)> = (0..BATCH)
        .map(|_| {
            (
                IronwoodDomain::for_compact_action(&CompactAction::from_parts(
                    Option::<Nullifier>::from(Nullifier::from_bytes(&hybrid.nf_old)).expect("nf"),
                    cmx,
                    EphemeralKeyBytes(hybrid.ephemeral_key),
                    conventional_enc.0[..52].try_into().expect("52 bytes"),
                )),
                Conventional {
                    ephemeral_key: hybrid.ephemeral_key,
                    cmx,
                    enc: conventional_enc,
                    domain: IronwoodDomain::for_compact_action(&CompactAction::from_parts(
                        Option::<Nullifier>::from(Nullifier::from_bytes(&hybrid.nf_old))
                            .expect("nf"),
                        cmx,
                        EphemeralKeyBytes(hybrid.ephemeral_key),
                        conventional_enc.0[..52].try_into().expect("52 bytes"),
                    )),
                },
            )
        })
        .collect();
    let stranger_batch_keys = [stranger.ivk_c().prepare()];

    let epk_bytes = EphemeralKeyBytes(hybrid.ephemeral_key);
    let prepared_epk =
        IronwoodDomain::prepare_epk(IronwoodDomain::epk(&epk_bytes).expect("valid ephemeral key"));
    let aead_key = [0x6bu8; 32];
    let aead_ciphertext: [u8; 564] = hybrid.enc_ciphertext[..564].try_into().expect("564");
    let aead_tag: [u8; 16] = hybrid.enc_ciphertext[564..].try_into().expect("16");

    // Everything below is checked once before it is timed: a benchmark of an operation that
    // does not do what its name says is worse than none.
    assert_eq!(
        owner.try_decrypt(&hybrid).expect("owner decrypts").note,
        note
    );
    assert!(stranger.try_decrypt(&hybrid).is_none());
    assert!(owner.try_decrypt(&rejected_after_note).is_none());
    assert_eq!(
        owner
            .try_decrypt_deferred(&hybrid)
            .expect("owner decrypts")
            .note,
        note
    );
    assert!(stranger.try_decrypt_deferred(&hybrid).is_none());
    assert!(owner.try_decrypt_deferred(&rejected_after_note).is_none());
    assert!(
        stranger
            .try_decrypt_with(&hybrid, FailureWork::DummyWork)
            .is_none()
    );
    assert!(stranger.dummy_work_is_complete(&hybrid));
    assert_eq!(
        owner
            .try_decrypt_conventional(&conventional_as_output)
            .expect("owner decrypts conventionally")
            .note,
        note
    );
    assert!(
        stranger
            .try_decrypt_conventional(&conventional_as_output)
            .is_none()
    );
    assert!(
        zcash_note_encryption::batch::try_note_decryption(&stranger_batch_keys, &batch)
            .iter()
            .all(Option::is_none)
    );
    assert!(!bool::from(
        sym_decrypt_select(&aead_key, &aead_ciphertext, &aead_tag).0
    ));
    assert!(try_note_decryption(&conventional.domain, &owner_prepared, &conventional).is_some());
    assert!(try_note_decryption(&conventional.domain, &stranger_prepared, &conventional).is_none());

    let sk_bytes = *owner.ivk_x();
    let sk_x = SecretKey::from_bytes(&sk_bytes);
    let d = *receiver.address().diversifier().as_array();
    let pk_x = *receiver.pk_x();
    let (ss_x, ct_x) = xiphos::encap(&m, &pk_x);

    let kopis_sk =
        <DecapsulationKey<Kopis768> as KeyInit>::new_from_slice(&sk_bytes).expect("32 bytes");
    let kopis_pk_bytes = kopis_sk.encapsulation_key().to_bytes();
    let kopis_pk = <EncapsulationKey<Kopis768> as TryKeyInit>::new_from_slice(&kopis_pk_bytes)
        .expect("992 bytes");
    let (kopis_ct, _) = kopis_pk.encapsulate_deterministic(&m);

    // ---------------------------------------------------------------- measurements
    let rows = vec![
        measure(
            "kopis768/keygen",
            "Kopis-768: expand a 32-byte secret key and derive its public key",
            || {
                let sk =
                    <DecapsulationKey<Kopis768> as KeyInit>::new_from_slice(black_box(&sk_bytes))
                        .expect("32 bytes");
                black_box(sk.encapsulation_key().to_bytes());
            },
        ),
        measure("kopis768/encap", "Kopis-768: encapsulate", || {
            black_box(kopis_pk.encapsulate_deterministic(black_box(&m)));
        }),
        measure("kopis768/decap", "Kopis-768: decapsulate", || {
            black_box(kopis_sk.decapsulate(black_box(&kopis_ct)));
        }),
        measure(
            "xiphos768/expand_secret_key",
            "Xiphos-768: expand a 32-byte secret key (once per viewing key)",
            || {
                black_box(SecretKey::from_bytes(black_box(&sk_bytes)));
            },
        ),
        measure(
            "xiphos768/public_key",
            "Xiphos-768: derive the public key for one diversifier (once per address)",
            || {
                black_box(sk_x.public_key(black_box(&d)));
            },
        ),
        measure("xiphos768/encap", "Xiphos-768: encapsulate", || {
            black_box(xiphos::encap(black_box(&m), black_box(&pk_x)));
        }),
        measure(
            "xiphos768/decap_accept",
            "Xiphos-768: decapsulate with a closure that only compares the key (accepted)",
            || {
                let out = sk_x.decap::<11, ()>(black_box(&ct_x), |k| ClosureOutput {
                    ok: k.ct_eq(&ss_x),
                    diversifier: d,
                    value: (),
                });
                black_box(out);
            },
        ),
        measure(
            "xiphos768/decap_closure_fails",
            "Xiphos-768: decapsulate with a closure that fails at once: the Xiphos share of \
             any failed trial (decrypt, hashes, fallback key derivation, re-encryption)",
            || {
                let out = sk_x.decap::<11, ()>(black_box(&ct_x), |k| ClosureOutput {
                    ok: k.ct_eq(&[0u8; 32]),
                    diversifier: d,
                    value: (),
                });
                black_box(out);
            },
        ),
        measure(
            "xiphos768/hash_ciphertext",
            "TurboSHAKE256 of the 1,088-byte ciphertext to 32 bytes: done once per output, \
             shared by all viewing keys (X:409-419)",
            || {
                let mut hasher = CTurboShake256::<{ xiphos::params::DOMSEP_CTHASH }>::default();
                hasher.update(black_box(&ct_x));
                let mut out = [0u8; 32];
                hasher.finalize_xof().read(&mut out);
                black_box(out);
            },
        ),
        measure(
            "xiphos768/hash_64_bytes",
            "TurboSHAKE256 of 64 bytes to 32 bytes: the per-key hash that derives the \
             provisional key from the message and the ciphertext hash",
            || {
                let mut hasher =
                    CTurboShake256::<{ xiphos::params::DOMSEP_SHAREDSECRET }>::default();
                hasher.update(black_box(&m));
                hasher.update(black_box(&ss_x));
                let mut out = [0u8; 32];
                hasher.finalize_xof().read(&mut out);
                black_box(out);
            },
        ),
        measure(
            "step/orchard_epk_decode",
            "orchard: decode ephemeralKey to a curve point",
            || {
                black_box(IronwoodDomain::epk(black_box(&epk_bytes)));
            },
        ),
        measure(
            "step/orchard_epk_decode_and_prepare",
            "orchard: decode ephemeralKey and build the window table a single trial uses",
            || {
                black_box(IronwoodDomain::prepare_epk(
                    IronwoodDomain::epk(black_box(&epk_bytes)).expect("valid"),
                ));
            },
        ),
        measure(
            "step/orchard_ka_agree_prepared",
            "orchard: key agreement with a prepared viewing key and a prepared ephemeral key",
            || {
                black_box(IronwoodDomain::ka_agree_dec(
                    &stranger_prepared,
                    black_box(&prepared_epk),
                ));
            },
        ),
        measure(
            "step/orchard_ka_agree_and_kdf",
            "orchard: the same key agreement followed by the ordinary KDF",
            || {
                black_box(IronwoodDomain::kdf(
                    IronwoodDomain::ka_agree_dec(&stranger_prepared, black_box(&prepared_epk)),
                    &epk_bytes,
                ));
            },
        ),
        measure(
            "step/own_ka_agree",
            "this crate: decode ephemeralKey, multiply by the viewing key, encode the result",
            || {
                black_box(stranger.bench_key_agreement(black_box(&hybrid.ephemeral_key)));
            },
        ),
        measure(
            "step/kdf_orchard",
            "the ordinary KDF: BLAKE2b-256 of 64 bytes",
            || {
                black_box(kdf_orchard(black_box(&m), &hybrid.ephemeral_key));
            },
        ),
        measure(
            "step/kdf_x_orchard",
            "the hybrid KDF: BLAKE2b-256 of 96 bytes",
            || {
                black_box(kdf_x_orchard(black_box(&m), &hybrid.ephemeral_key, &ss_x));
            },
        ),
        measure(
            "step/aead_reject",
            "chacha20poly1305 on a 564-byte note ciphertext with a key that does not fit: \
             compute the tag, compare, return",
            || {
                let mut buf = aead_ciphertext;
                black_box(
                    ChaCha20Poly1305::new(&aead_key.into())
                        .decrypt_inout_detached(
                            &Nonce::default(),
                            &[],
                            (&mut buf[..]).into(),
                            &aead_tag.into(),
                        )
                        .is_ok(),
                );
            },
        ),
        measure(
            "step/aead_select_reject",
            "EXPERIMENT: the selecting authenticated decryption on the same input: compute \
             the tag, compare, apply the keystream anyway, select",
            || {
                black_box(sym_decrypt_select(
                    black_box(&aead_key),
                    &aead_ciphertext,
                    &aead_tag,
                ));
            },
        ),
        measure(
            "ironwood/note_commitment",
            "Orchard note commitment (Sinsemilla) of one note",
            || {
                black_box(black_box(&note).commitment());
            },
        ),
        measure(
            "ironwood/trial_success",
            "conventional Ironwood trial decryption of the wallet's own output",
            || {
                black_box(try_note_decryption(
                    &conventional.domain,
                    &owner_prepared,
                    black_box(&conventional),
                ));
            },
        ),
        measure(
            "ironwood/trial_fail",
            "conventional Ironwood trial decryption of someone else's output (today's cost \
             per output and key)",
            || {
                black_box(try_note_decryption(
                    &conventional.domain,
                    &stranger_prepared,
                    black_box(&conventional),
                ));
            },
        ),
        per_item(
            measure(
                "ironwood/batch_trial_fail",
                "conventional Ironwood trial decryption of someone else's outputs through \
                 zcash_note_encryption's batch interface, 64 outputs and one key per call; \
                 time per output. How wallets scan today",
                || {
                    black_box(zcash_note_encryption::batch::try_note_decryption(
                        &stranger_batch_keys,
                        black_box(&batch),
                    ));
                },
            ),
            BATCH,
        ),
        measure(
            "baseline/trial_success",
            "conventional Ironwood trial decryption of the wallet's own output, by this \
             crate's classical code (no Xiphos)",
            || {
                black_box(owner.try_decrypt_conventional(black_box(&conventional_as_output)));
            },
        ),
        measure(
            "baseline/trial_fail",
            "conventional Ironwood trial decryption of someone else's output, by this \
             crate's classical code (no Xiphos): the same-code baseline for the hybrid rows",
            || {
                black_box(stranger.try_decrypt_conventional(black_box(&conventional_as_output)));
            },
        ),
        measure(
            "hybrid/encrypt_note",
            "hybrid encryption of one note (sender)",
            || {
                black_box(encrypt_note(&note, &memo, &receiver, black_box(&m)).is_ok());
            },
        ),
        measure(
            "hybrid/trial_success",
            "hybrid trial decryption of the wallet's own output",
            || {
                black_box(owner.try_decrypt(black_box(&hybrid)));
            },
        ),
        measure(
            "hybrid/trial_reject_after_note",
            "hybrid trial decryption of an output that decrypts as a note and is rejected by \
             Xiphos afterwards (closure succeeds, re-encryption fails)",
            || {
                black_box(owner.try_decrypt(black_box(&rejected_after_note)));
            },
        ),
        measure(
            "hybrid/trial_fail_early_exit",
            "hybrid trial decryption of someone else's output; the closure returns at the \
             first failed check (not allowed by the draft)",
            || {
                black_box(stranger.try_decrypt_with(black_box(&hybrid), FailureWork::EarlyExit));
            },
        ),
        measure(
            "hybrid/trial_fail_dummy_work",
            "hybrid trial decryption of someone else's output; after the failed check the \
             closure does the remaining note-decryption steps on a dummy plaintext (cost \
             model of what the draft requires)",
            || {
                black_box(stranger.try_decrypt_with(black_box(&hybrid), FailureWork::DummyWork));
            },
        ),
        measure(
            "deferred/trial_success",
            "EXPERIMENT, not in the draft: hybrid trial decryption of the wallet's own output \
             with the note checks deferred until Xiphos has accepted",
            || {
                black_box(owner.try_decrypt_deferred(black_box(&hybrid)));
            },
        ),
        measure(
            "deferred/trial_reject_after_closure",
            "EXPERIMENT, not in the draft: the closure (KDF, selecting AEAD, diversifier) \
             succeeds and Xiphos rejects; no note check runs",
            || {
                black_box(owner.try_decrypt_deferred(black_box(&rejected_after_note)));
            },
        ),
        measure(
            "deferred/trial_fail",
            "EXPERIMENT, not in the draft: hybrid trial decryption of someone else's output \
             in the deferred order; the authenticated decryption selects instead of branching",
            || {
                black_box(stranger.try_decrypt_deferred(black_box(&hybrid)));
            },
        ),
    ];

    let median = |name: &str| {
        rows.iter()
            .find(|r| r.name == name)
            .expect("row exists")
            .median_ns
    };
    let orchard_single = median("ironwood/trial_fail");
    let orchard_batch = median("ironwood/batch_trial_fail");
    let own_baseline = median("baseline/trial_fail");
    let early = median("hybrid/trial_fail_early_exit");
    let dummy = median("hybrid/trial_fail_dummy_work");
    let commitment = median("ironwood/note_commitment");
    let xiphos_fail = median("xiphos768/decap_closure_fails");
    let hash_ct = median("xiphos768/hash_ciphertext");
    let reject_after = median("hybrid/trial_reject_after_note");
    let deferred_fail = median("deferred/trial_fail");
    let deferred_reject = median("deferred/trial_reject_after_closure");

    // Three baselines for "a failed conventional trial", because they are computed by
    // different code and differ:
    //   baseline_fail        this crate's classical code, single trial. The hybrid rows use
    //                        the same classical code, so ratios to it isolate what the draft
    //                        adds.
    //   ironwood_fail        orchard + zcash_note_encryption, single trial.
    //   ironwood_batch_fail  the same crates through their batch interface, per output.
    let bases: [(&'static str, f64); 3] = [
        ("baseline_fail", own_baseline),
        ("ironwood_fail", orchard_single),
        ("ironwood_batch_fail", orchard_batch),
    ];
    let numerators: [(&'static str, &'static str, f64); 6] = [
        (
            "xiphos_decap_closure_fails",
            "what the KEM adds to a failed trial",
            xiphos_fail,
        ),
        (
            "hybrid_fail_early_exit",
            "failed hybrid trial, closure returns at the first failed check (not allowed by \
             the draft)",
            early,
        ),
        (
            "hybrid_fail_dummy_work",
            "failed hybrid trial with dummy work, orchard as it is (two note commitments)",
            dummy,
        ),
        (
            "(hybrid_fail_dummy_work - note_commitment)",
            "failed hybrid trial with dummy work and ONE note commitment, as the draft's \
             steps F:354-370 need",
            dummy - commitment,
        ),
        (
            "deferred_fail",
            "EXPERIMENT, not in the draft: failed trial in the deferred order",
            deferred_fail,
        ),
        (
            "deferred_reject_after_closure",
            "EXPERIMENT, not in the draft: closure succeeds and Xiphos rejects, deferred order",
            deferred_reject,
        ),
    ];
    let mut derived = Vec::new();
    for (num_name, num_what, num) in numerators {
        for (base_name, base) in bases {
            derived.push(Derived {
                name: format!("{num_name} / {base_name}"),
                what: format!("{num_what}; relative to {base_name}"),
                value: num / base,
                unit: "ratio",
            });
        }
    }
    derived.extend([
        Derived {
            name: "ironwood_fail - baseline_fail".into(),
            what: "how much more a single conventional trial costs through orchard and \
                   zcash_note_encryption than through this crate's classical code; see the \
                   step/ rows for where it goes"
                .into(),
            value: orchard_single - own_baseline,
            unit: "ns",
        },
        Derived {
            name: "hybrid_fail_early_exit - baseline_fail".into(),
            what: "what the hybrid construction adds to a failed trial computed by the same \
                   classical code; compare with xiphos768/decap_closure_fails"
                .into(),
            value: early - own_baseline,
            unit: "ns",
        },
        Derived {
            name: "xiphos_decap_closure_fails / hybrid_fail_dummy_work".into(),
            what: "share of the failed trial with dummy work spent in Xiphos".into(),
            value: xiphos_fail / dummy,
            unit: "fraction",
        },
        Derived {
            name: "hybrid_fail_dummy_work - hybrid_fail_early_exit".into(),
            what: "cost of the dummy note-decryption steps".into(),
            value: dummy - early,
            unit: "ns",
        },
        Derived {
            name: "2 * note_commitment / (hybrid_fail_dummy_work - hybrid_fail_early_exit)".into(),
            what: "share of the dummy steps taken by the two note commitments they contain".into(),
            value: 2.0 * commitment / (dummy - early),
            unit: "fraction",
        },
        Derived {
            name: "hybrid_reject_after_note - hybrid_fail_early_exit".into(),
            what: "drafted order with an early-exit closure: extra time when the closure \
                   succeeds and Xiphos rejects, over a failed trial. The timing difference \
                   the draft's requirements exist to remove"
                .into(),
            value: reject_after - early,
            unit: "ns",
        },
        Derived {
            name: "deferred_reject_after_closure - deferred_fail".into(),
            what: "EXPERIMENT, not in the draft: the same difference in the deferred order".into(),
            value: deferred_reject - deferred_fail,
            unit: "ns",
        },
        Derived {
            name: "hash_ciphertext / xiphos_decap_closure_fails".into(),
            what: "share of one Xiphos decapsulation that the ciphertext hash accounts for: \
                   what each additional viewing key saves by sharing it (X:409-419)"
                .into(),
            value: hash_ct / xiphos_fail,
            unit: "fraction",
        },
    ]);

    // ---------------------------------------------------------------- output
    println!(
        "{:<38} {:>12} {:>12} {:>12}",
        "operation", "median", "min", "max"
    );
    for r in &rows {
        println!(
            "{:<38} {:>9.2} µs {:>9.2} µs {:>9.2} µs",
            r.name,
            r.median_ns / 1e3,
            r.min_ns / 1e3,
            r.max_ns / 1e3
        );
    }
    println!();
    for d in &derived {
        match d.unit {
            "ns" => println!("{:<82} {:>9.2} µs", d.name, d.value / 1e3),
            _ => println!("{:<82} {:>9.2}", d.name, d.value),
        }
    }
    println!();
    println!(
        "{BATCHES} batches of about {} ms per operation; one thread; see crates/xiphos-bench.",
        TARGET_BATCH.as_millis()
    );

    if let Some(path) = json_path {
        let report = Report {
            schema: "xiphos-bench/1",
            spec: format!("zcash/zips pull request #1499 @ {}", xiphos::SPEC_COMMIT),
            method: format!(
                "{BATCHES} batches per operation, batch size chosen for about {} ms, \
                 per-operation time of the median, fastest and slowest batch; one thread",
                TARGET_BATCH.as_millis()
            ),
            rows,
            derived,
        };
        let mut text = serde_json::to_string_pretty(&report).expect("serializes");
        text.push('\n');
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("xiphos-bench: cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
