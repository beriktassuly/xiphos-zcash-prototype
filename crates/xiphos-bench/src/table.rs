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

struct Run {
    label: String,
    cpu: String,
    date: String,
    median: BTreeMap<String, f64>,
}

fn env_field(env: &str, key: &str) -> String {
    env.lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| "not recorded".into())
}

fn load(dir: &str) -> Result<Run, String> {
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
    (
        "`ironwood/trial_fail`: a failed conventional trial (today)",
        |m| get(m, "ironwood/trial_fail").map(micros),
    ),
    (
        "`xiphos768/decap_closure_fails`: the Xiphos part of a failed trial",
        |m| get(m, "xiphos768/decap_closure_fails").map(micros),
    ),
    (
        "`ironwood/note_commitment`: one Orchard note commitment",
        |m| get(m, "ironwood/note_commitment").map(micros),
    ),
    (
        "**Failed hybrid trial, relative to a failed conventional trial**",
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
        "Medians of 31 batches, one thread, no batching across outputs. A timing from one \
         machine says little about another; the ratios are what carry over. \
         \"not in this run\" marks a row the run predates."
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
        let cell = |label: &str| {
            let (_, f) = LINES
                .iter()
                .find(|(l, _)| l.contains(label))
                .expect("line exists");
            f(&m)
        };
        assert_eq!(cell("`ironwood/trial_fail`").as_deref(), Some("100.0 µs"));
        assert_eq!(cell("two note commitments").as_deref(), Some("10.00"));
        assert_eq!(cell("one note commitment, as").as_deref(), Some("7.00"));
        // A run recorded before the deferred rows existed.
        assert_eq!(cell("note checks deferred"), None);
    }
}
