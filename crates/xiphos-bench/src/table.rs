//! Puts recorded runs side by side: `xiphos-bench --table <directory>...` reads
//! `trial-decryption.json` and `env.txt` from each directory and prints one Markdown table
//! with a column per run. `make measurements` writes it to `docs/measurements/TABLE.md`, so
//! that the figures quoted in `FINDINGS.md` are never copied by hand.

use std::{collections::BTreeMap, fs, path::Path, process::ExitCode};

use serde::Deserialize;

#[derive(Deserialize)]
struct RecordedRow {
    name: String,
    median_ns: f64,
}

#[derive(Deserialize)]
struct Recorded {
    rows: Vec<RecordedRow>,
}

pub(crate) struct Run {
    pub(crate) label: String,
    pub(crate) cpu: String,
    pub(crate) date: String,
    pub(crate) median: BTreeMap<String, f64>,
}

fn env_field(env: &str, key: &str) -> String {
    env.lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| "not recorded".into())
}

pub(crate) fn load(dir: &str) -> Result<Run, String> {
    let path = Path::new(dir);
    let json = fs::read_to_string(path.join("trial-decryption.json"))
        .map_err(|e| format!("{dir}/trial-decryption.json: {e}"))?;
    let recorded: Recorded =
        serde_json::from_str(&json).map_err(|e| format!("{dir}/trial-decryption.json: {e}"))?;
    let env = fs::read_to_string(path.join("env.txt")).unwrap_or_default();
    Ok(Run {
        label: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| dir.to_string()),
        cpu: env_field(&env, "cpu:"),
        date: env_field(&env, "date_utc:"),
        median: recorded
            .rows
            .into_iter()
            .map(|r| (r.name, r.median_ns))
            .collect(),
    })
}

/// One line of the table: a label and how to compute its cell from a run's medians (in ns).
/// `None` when the run predates a row.
type Cell = fn(&BTreeMap<String, f64>) -> Option<String>;

fn get(m: &BTreeMap<String, f64>, name: &str) -> Option<f64> {
    m.get(name).copied()
}

fn micros(v: f64) -> String {
    format!("{:.1} µs", v / 1e3)
}

fn ratio(v: f64) -> String {
    format!("{v:.2}")
}

const LINES: &[(&str, Cell)] = &[
    ("**A failed conventional trial, three ways**", |_| {
        Some(String::new())
    }),
    (
        "`ironwood/trial_fail`: `orchard` and `zcash_note_encryption`, one trial at a time",
        |m| get(m, "ironwood/trial_fail").map(micros),
    ),
    (
        "`ironwood/batch_trial_fail`: the same crates through their batch interface, per output",
        |m| get(m, "ironwood/batch_trial_fail").map(micros),
    ),
    (
        "`baseline/trial_fail`: this repository's classical code, one trial at a time; the code the hybrid rows share",
        |m| get(m, "baseline/trial_fail").map(micros),
    ),
    ("**Where the difference between them is**", |_| {
        Some(String::new())
    }),
    (
        "`step/orchard_epk_decode_and_prepare`: `orchard` decodes the ephemeral key and builds a window table",
        |m| get(m, "step/orchard_epk_decode_and_prepare").map(micros),
    ),
    (
        "`step/orchard_ka_agree_prepared`: `orchard` key agreement with prepared keys",
        |m| get(m, "step/orchard_ka_agree_prepared").map(micros),
    ),
    (
        "`step/own_ka_agree`: this repository decodes, multiplies and encodes",
        |m| get(m, "step/own_ka_agree").map(micros),
    ),
    (
        "`step/aead_reject`: authenticated decryption that fails",
        |m| get(m, "step/aead_reject").map(micros),
    ),
    (
        "`step/aead_select_reject`: EXPERIMENT, the selecting authenticated decryption that fails",
        |m| get(m, "step/aead_select_reject").map(micros),
    ),
    ("**What Xiphos adds to a failed trial**", |_| {
        Some(String::new())
    }),
    (
        "`xiphos768/decap_closure_fails`: decrypt, hashes, fallback key derivation, re-encryption",
        |m| get(m, "xiphos768/decap_closure_fails").map(micros),
    ),
    (
        "measured directly: `hybrid/trial_fail_early_exit` − `baseline/trial_fail`",
        |m| {
            Some(micros(
                get(m, "hybrid/trial_fail_early_exit")? - get(m, "baseline/trial_fail")?,
            ))
        },
    ),
    ("as a fraction of `baseline/trial_fail`", |m| {
        Some(ratio(
            get(m, "xiphos768/decap_closure_fails")? / get(m, "baseline/trial_fail")?,
        ))
    }),
    ("as a fraction of `ironwood/trial_fail`", |m| {
        Some(ratio(
            get(m, "xiphos768/decap_closure_fails")? / get(m, "ironwood/trial_fail")?,
        ))
    }),
    ("as a fraction of `ironwood/batch_trial_fail`", |m| {
        Some(ratio(
            get(m, "xiphos768/decap_closure_fails")? / get(m, "ironwood/batch_trial_fail")?,
        ))
    }),
    (
        "`ironwood/note_commitment`: one Orchard note commitment, for scale",
        |m| get(m, "ironwood/note_commitment").map(micros),
    ),
    (
        "**Failed hybrid trial relative to `baseline/trial_fail` (same classical code: what the draft adds)**",
        |_| Some(String::new()),
    ),
    (
        "closure returns at the first failed check (not allowed by the draft)",
        |m| {
            Some(ratio(
                get(m, "hybrid/trial_fail_early_exit")? / get(m, "baseline/trial_fail")?,
            ))
        },
    ),
    (
        "closure does the remaining steps on a dummy plaintext, `orchard` as it is (two note commitments)",
        |m| {
            Some(ratio(
                get(m, "hybrid/trial_fail_dummy_work")? / get(m, "baseline/trial_fail")?,
            ))
        },
    ),
    (
        "the same with one note commitment, as the draft's steps need",
        |m| {
            Some(ratio(
                (get(m, "hybrid/trial_fail_dummy_work")? - get(m, "ironwood/note_commitment")?)
                    / get(m, "baseline/trial_fail")?,
            ))
        },
    ),
    (
        "EXPERIMENT, not in the draft: note checks deferred until Xiphos accepted",
        |m| {
            Some(ratio(
                get(m, "deferred/trial_fail")? / get(m, "baseline/trial_fail")?,
            ))
        },
    ),
    (
        "EXPERIMENT, not in the draft: the same when the closure succeeds and Xiphos rejects",
        |m| {
            Some(ratio(
                get(m, "deferred/trial_reject_after_closure")? / get(m, "baseline/trial_fail")?,
            ))
        },
    ),
    (
        "**Failed hybrid trial relative to `ironwood/trial_fail` (different classical code)**",
        |_| Some(String::new()),
    ),
    (
        "closure returns at the first failed check (not allowed by the draft)",
        |m| {
            Some(ratio(
                get(m, "hybrid/trial_fail_early_exit")? / get(m, "ironwood/trial_fail")?,
            ))
        },
    ),
    (
        "closure does the remaining steps on a dummy plaintext, `orchard` as it is (two note commitments)",
        |m| {
            Some(ratio(
                get(m, "hybrid/trial_fail_dummy_work")? / get(m, "ironwood/trial_fail")?,
            ))
        },
    ),
    (
        "the same with one note commitment, as the draft's steps need",
        |m| {
            Some(ratio(
                (get(m, "hybrid/trial_fail_dummy_work")? - get(m, "ironwood/note_commitment")?)
                    / get(m, "ironwood/trial_fail")?,
            ))
        },
    ),
    (
        "EXPERIMENT, not in the draft: note checks deferred until Xiphos accepted",
        |m| {
            Some(ratio(
                get(m, "deferred/trial_fail")? / get(m, "ironwood/trial_fail")?,
            ))
        },
    ),
    (
        "EXPERIMENT, not in the draft: the same when the closure succeeds and Xiphos rejects",
        |m| {
            Some(ratio(
                get(m, "deferred/trial_reject_after_closure")? / get(m, "ironwood/trial_fail")?,
            ))
        },
    ),
    (
        "**Failed hybrid trial relative to `ironwood/batch_trial_fail` (different classical code; the hybrid rows are not batched)**",
        |_| Some(String::new()),
    ),
    (
        "closure returns at the first failed check (not allowed by the draft)",
        |m| {
            Some(ratio(
                get(m, "hybrid/trial_fail_early_exit")? / get(m, "ironwood/batch_trial_fail")?,
            ))
        },
    ),
    (
        "closure does the remaining steps on a dummy plaintext, `orchard` as it is (two note commitments)",
        |m| {
            Some(ratio(
                get(m, "hybrid/trial_fail_dummy_work")? / get(m, "ironwood/batch_trial_fail")?,
            ))
        },
    ),
    (
        "the same with one note commitment, as the draft's steps need",
        |m| {
            Some(ratio(
                (get(m, "hybrid/trial_fail_dummy_work")? - get(m, "ironwood/note_commitment")?)
                    / get(m, "ironwood/batch_trial_fail")?,
            ))
        },
    ),
    (
        "EXPERIMENT, not in the draft: note checks deferred until Xiphos accepted",
        |m| {
            Some(ratio(
                get(m, "deferred/trial_fail")? / get(m, "ironwood/batch_trial_fail")?,
            ))
        },
    ),
    (
        "EXPERIMENT, not in the draft: the same when the closure succeeds and Xiphos rejects",
        |m| {
            Some(ratio(
                get(m, "deferred/trial_reject_after_closure")?
                    / get(m, "ironwood/batch_trial_fail")?,
            ))
        },
    ),
    (
        "**Extra time when the closure succeeds and Xiphos rejects, over a failed trial**",
        |_| Some(String::new()),
    ),
    ("drafted order, closure with early exit", |m| {
        Some(micros(
            get(m, "hybrid/trial_reject_after_note")? - get(m, "hybrid/trial_fail_early_exit")?,
        ))
    }),
    ("EXPERIMENT, not in the draft: deferred order", |m| {
        Some(micros(
            get(m, "deferred/trial_reject_after_closure")? - get(m, "deferred/trial_fail")?,
        ))
    }),
    (
        "**Sharing the ciphertext hash between viewing keys**",
        |_| Some(String::new()),
    ),
    (
        "`xiphos768/hash_ciphertext` as a fraction of `xiphos768/decap_closure_fails`",
        |m| {
            Some(ratio(
                get(m, "xiphos768/hash_ciphertext")? / get(m, "xiphos768/decap_closure_fails")?,
            ))
        },
    ),
];

pub fn print(dirs: &[String]) -> ExitCode {
    if dirs.is_empty() {
        eprintln!("xiphos-bench --table: no measurement directory given");
        return ExitCode::from(2);
    }
    let mut runs = Vec::new();
    for dir in dirs {
        match load(dir) {
            Ok(run) => runs.push(run),
            Err(e) => {
                eprintln!("xiphos-bench --table: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    println!("# Recorded runs of `make bench`, side by side");
    println!();
    println!(
        "Generated by `make measurements` from the `trial-decryption.json` and `env.txt` of each \
         directory. Do not edit by hand."
    );
    println!();
    println!(
        "Medians of 31 batches, one thread. A timing from one machine says little about \
         another; the ratios are what carry over. \"not in this run\" marks a row the run \
         predates."
    );
    println!();
    println!(
        "**Which baseline.** A failed conventional trial is measured three ways, because the \
         code differs. The hybrid rows are built on this repository's own classical code, so \
         only ratios to `baseline/trial_fail` isolate what the draft adds. Ratios to the two \
         `ironwood/` rows also contain the difference between that code and `orchard`'s, and \
         the batch row additionally shares work across outputs, which the hybrid rows here \
         do not do."
    );
    println!();

    print!("| |");
    for r in &runs {
        print!(" `{}` |", r.label);
    }
    println!();
    print!("|---|");
    for _ in &runs {
        print!("---|");
    }
    println!();
    print!("| CPU |");
    for r in &runs {
        print!(" {} |", r.cpu);
    }
    println!();
    print!("| Recorded (UTC) |");
    for r in &runs {
        print!(" {} |", r.date);
    }
    println!();
    for (label, cell) in LINES {
        print!("| {label} |");
        for r in &runs {
            print!(
                " {} |",
                cell(&r.median).unwrap_or_else(|| "not in this run".into())
            );
        }
        println!();
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_fields() {
        let env = "date_utc:      2026-12-13T17:08:06Z\ncpu:           Some CPU @ 2.10GHz\n";
        assert_eq!(env_field(env, "cpu:"), "Some CPU @ 2.10GHz");
        assert_eq!(env_field(env, "date_utc:"), "2026-12-13T17:08:06Z");
        assert_eq!(env_field(env, "valgrind:"), "not recorded");
    }

    #[test]
    fn cells_use_the_rows_they_name_and_say_when_one_is_missing() {
        let mut m = BTreeMap::new();
        m.insert("ironwood/trial_fail".to_string(), 100_000.0);
        m.insert("ironwood/note_commitment".to_string(), 300_000.0);
        m.insert("hybrid/trial_fail_dummy_work".to_string(), 1_000_000.0);
        m.insert("xiphos768/decap_closure_fails".to_string(), 30_000.0);
        // The n-th line whose label contains `label`.
        let cell = |label: &str, n: usize| {
            let (_, f) = LINES
                .iter()
                .filter(|(l, _)| l.contains(label))
                .nth(n)
                .expect("line exists");
            f(&m)
        };
        assert_eq!(
            cell("`ironwood/trial_fail`: ", 0).as_deref(),
            Some("100.0 µs")
        );
        assert_eq!(
            cell("as a fraction of `ironwood/trial_fail`", 0).as_deref(),
            Some("0.30")
        );
        // The three groups of ratios come in the order: own baseline, orchard, orchard batch.
        assert_eq!(cell("two note commitments", 0), None);
        assert_eq!(cell("two note commitments", 1).as_deref(), Some("10.00"));
        assert_eq!(cell("one note commitment, as", 1).as_deref(), Some("7.00"));
        assert_eq!(cell("two note commitments", 2), None);
        // A run recorded before a row existed.
        assert_eq!(cell("`baseline/trial_fail`: ", 0), None);
        assert_eq!(cell("note checks deferred", 1), None);
    }

    #[test]
    fn every_group_of_ratios_has_the_same_five_cases() {
        let count = |needle: &str| LINES.iter().filter(|(l, _)| l.contains(needle)).count();
        assert_eq!(count("Failed hybrid trial relative to"), 3);
        assert_eq!(count("closure returns at the first failed check"), 3);
        assert_eq!(count("two note commitments"), 3);
        assert_eq!(count("one note commitment, as"), 3);
        assert_eq!(count("note checks deferred until Xiphos accepted"), 3);
        assert_eq!(count("the same when the closure succeeds"), 3);
    }
}
