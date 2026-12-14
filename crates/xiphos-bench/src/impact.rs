//! What the draft means for a wallet that scans a day of chain: `xiphos-bench --impact
//! <directory>...` reads the recorded runs and prints `docs/measurements/IMPACT.md`
//! (`make impact`).
//!
//! Three kinds of input, kept apart:
//!
//! * **consensus constants**, each with the document it is taken from;
//! * **sizes**, obtained by serializing an output built by this repository's code;
//! * **times**, read from the recorded `trial-decryption.json` files, never typed in.
//!
//! Everything printed is arithmetic on those. The result is an estimate of an upper bound:
//! every block full, every trial a failed one, one thread, no batching of the hybrid rows.

use std::{collections::BTreeMap, fmt::Write as _, process::ExitCode};

use orchard::{
    Note,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{NoteVersion, RandomSeed, Rho},
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};
use xiphos_zcash::{HybridIvk, HybridOutput, encrypt_note, encrypt_outgoing_unrecoverable};

use crate::table::{Run, load};

/// The copy of `zcash/zips` the constants below were read from.
const ZIPS_COMMIT: &str = "a8afa34a097f104e7c094c1ec1c5f270b02ee8ab (main, 13 December 2026)";

const SECONDS_PER_DAY: u64 = 86_400;

/// ZIP 218 (Status: Final), "Specification": `PostNU7PoWTargetSpacing := 25 seconds`. In
/// force on Mainnet from the NU7 activation height 3,543,405 given in the same ZIP.
const TARGET_SPACING_ZIP_218: u64 = 25;
/// ZIP 218: "A global shielded budget of 330 across all pools", with "A maximum of 330
/// Orchard actions per block" and "A maximum of 330 Ironwood actions per block" under it.
const SHIELDED_BUDGET_ZIP_218: u64 = 330;

/// ZIP 223 (Status: Draft, not scheduled): target spacing 20 seconds.
const TARGET_SPACING_ZIP_223: u64 = 20;
/// ZIP 223: Orchard-protocol action limits and the global shielded budget "from 330 to 264".
const SHIELDED_BUDGET_ZIP_223: u64 = 264;

const fn actions_per_day(target_spacing: u64, budget: u64) -> u64 {
    SECONDS_PER_DAY / target_spacing * budget
}

/// The largest number of Orchard-protocol actions a day of Mainnet can carry today.
const MAX_ACTIONS_PER_DAY: u64 = actions_per_day(TARGET_SPACING_ZIP_218, SHIELDED_BUDGET_ZIP_218);

// ZIP 223 changes both factors and leaves the product where it is; the tables below hold for
// it unchanged. Checked at compile time so that the sentence in the output cannot go stale.
const _: () = assert!(
    actions_per_day(TARGET_SPACING_ZIP_223, SHIELDED_BUDGET_ZIP_223) == MAX_ACTIONS_PER_DAY
);

/// Sizes of the compact forms, in bytes, by serializing one output.
pub(crate) struct CompactSizes {
    pub(crate) conventional: usize,
    pub(crate) hybrid: usize,
}

pub(crate) fn compact_sizes() -> CompactSizes {
    // A fixed test payment; only the lengths of its serializations are used.
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([7; 32])).expect("test key");
    let ivk = HybridIvk::from_fvk(&FullViewingKey::from(&sk), Scope::External);
    let receiver = ivk.receiver_at(0u32);
    let rho = Option::<Rho>::from(Rho::from_bytes(&[5u8; 32])).expect("canonical");
    let note = (0u8..=255)
        .find_map(|i| {
            let mut rseed = [0x33u8; 32];
            rseed[0] = i;
            Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed, &rho)).and_then(|rseed| {
                Option::<Note>::from(Note::from_parts(
                    *receiver.address(),
                    NoteValue::from_raw(1),
                    rho,
                    rseed,
                    NoteVersion::V3,
                ))
            })
        })
        .expect("a valid note");
    let cv = ValueCommitment::derive(
        NoteValue::from_raw(0) - NoteValue::from_raw(1),
        Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([1u8; 32]))
            .expect("canonical"),
    );
    let output = HybridOutput::assemble(
        &note,
        &cv,
        encrypt_note(&note, &[0u8; 512], &receiver, &[0x5a; 32]).expect("encrypts"),
        encrypt_outgoing_unrecoverable(&[1; 32], &[2; 64]),
    );
    CompactSizes {
        conventional: output.compact_conventional().len(),
        hybrid: output.compact_hybrid().len(),
    }
}

fn thousands(n: u64) -> String {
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

/// Megabytes (10^6 bytes), one decimal.
fn megabytes(bytes: u64) -> String {
    let tenths = (bytes + 50_000) / 100_000;
    format!("{}.{} MB", thousands(tenths / 10), tenths % 10)
}

/// A duration given in nanoseconds per action, for `actions` actions.
fn duration(ns_per_action: f64, actions: u64) -> String {
    let seconds = ns_per_action * actions as f64 / 1e9;
    if seconds >= 120.0 {
        format!(
            "{} s ({:.1} min)",
            thousands(seconds.round() as u64),
            seconds / 60.0
        )
    } else {
        format!("{seconds:.1} s")
    }
}

/// One line of the CPU table: a label and the time of one failed trial, in ns.
type Trial = fn(&BTreeMap<String, f64>) -> Option<f64>;

const TRIALS: &[(&str, Trial)] = &[
    (
        "today: `orchard` through its batch interface (`ironwood/batch_trial_fail`)",
        |m| m.get("ironwood/batch_trial_fail").copied(),
    ),
    (
        "today: `orchard`, one trial at a time (`ironwood/trial_fail`)",
        |m| m.get("ironwood/trial_fail").copied(),
    ),
    (
        "today: this repository's classical code, which the hybrid rows share (`baseline/trial_fail`)",
        |m| m.get("baseline/trial_fail").copied(),
    ),
    (
        "draft: failing closure does the remaining steps on a dummy plaintext, `orchard` as it is, two note commitments (`hybrid/trial_fail_dummy_work`)",
        |m| m.get("hybrid/trial_fail_dummy_work").copied(),
    ),
    (
        "draft: the same with one note commitment, as the draft's steps need (the row above − `ironwood/note_commitment`)",
        |m| Some(m.get("hybrid/trial_fail_dummy_work")? - m.get("ironwood/note_commitment")?),
    ),
    (
        "EXPERIMENT, not in the draft: note checks deferred until Xiphos accepted (`deferred/trial_fail`)",
        |m| m.get("deferred/trial_fail").copied(),
    ),
];

pub(crate) fn render(runs: &[Run]) -> String {
    let sizes = compact_sizes();
    let (conv, hyb) = (sizes.conventional as u64, sizes.hybrid as u64);
    let blocks = SECONDS_PER_DAY / TARGET_SPACING_ZIP_218;
    let mut o = String::new();
    let w = &mut o;

    writeln!(
        w,
        "# A day of chain for a scanning wallet, today and under the draft\n"
    )
    .unwrap();
    writeln!(
        w,
        "Generated by `make impact` from the `trial-decryption.json` of each directory here, \
         from sizes obtained by serializing an output with this repository's code, and from \
         the consensus constants listed below. Do not edit by hand.\n"
    )
    .unwrap();
    writeln!(
        w,
        "**What kind of numbers these are.** Estimates computed from measurements, not \
         measurements of a wallet. The times come from a laptop and a shared CI runner, one \
         thread; the hybrid rows are not batched; none of this was run on a phone. The load \
         is the largest the consensus rules allow: every block full of Orchard-protocol \
         actions, every one of them a failed trial for the scanning key. It is an upper \
         bound on a day, not a description of one.\n"
    )
    .unwrap();

    writeln!(w, "## Load\n").unwrap();
    writeln!(w, "| | | Source |").unwrap();
    writeln!(w, "|---|---|---|").unwrap();
    writeln!(
        w,
        "| Block target spacing | {TARGET_SPACING_ZIP_218} s | ZIP 218 (Final), \
         `PostNU7PoWTargetSpacing`; Mainnet NU7 activation height 3,543,405 |"
    )
    .unwrap();
    writeln!(
        w,
        "| Blocks per day | {} | 86,400 s / {TARGET_SPACING_ZIP_218} s |",
        thousands(blocks)
    )
    .unwrap();
    writeln!(
        w,
        "| Orchard-protocol actions per block, at most | {SHIELDED_BUDGET_ZIP_218} | ZIP 218: \
         global shielded budget of 330 across all pools; at most 330 Orchard and at most 330 \
         Ironwood actions |"
    )
    .unwrap();
    writeln!(
        w,
        "| **Actions per day, at most** | **{}** | product of the two rows above |",
        thousands(MAX_ACTIONS_PER_DAY)
    )
    .unwrap();
    writeln!(
        w,
        "| The same under ZIP 223 (Draft, not scheduled) | {} | {TARGET_SPACING_ZIP_223} s and \
         {SHIELDED_BUDGET_ZIP_223} actions: {} blocks × {SHIELDED_BUDGET_ZIP_223}; the daily \
         maximum does not change |",
        thousands(actions_per_day(
            TARGET_SPACING_ZIP_223,
            SHIELDED_BUDGET_ZIP_223
        )),
        thousands(SECONDS_PER_DAY / TARGET_SPACING_ZIP_223)
    )
    .unwrap();
    writeln!(w, "\nConstants read from `zcash/zips` at {ZIPS_COMMIT}.\n").unwrap();
    writeln!(
        w,
        "**No figure for the real load.** A dated, reliable count of Orchard and Ironwood \
         actions per day over 30 days was not found when this was written (14 December 2026). \
         Both tables are linear in the number of actions; the \"per 100,000 actions\" entries \
         are there so that any load can be read off.\n"
    )
    .unwrap();

    writeln!(
        w,
        "## Bandwidth: the compact data a light wallet downloads\n"
    )
    .unwrap();
    writeln!(
        w,
        "| | Bytes per action | Per 100,000 actions | Per day at the maximum |"
    )
    .unwrap();
    writeln!(w, "|---|---|---|---|").unwrap();
    writeln!(
        w,
        "| today: nullifier, `cmx`, `ephemeralKey`, 52 bytes of `encCiphertext` | {} | {} | {} |",
        thousands(conv),
        megabytes(conv * 100_000),
        megabytes(conv * MAX_ACTIONS_PER_DAY)
    )
    .unwrap();
    writeln!(
        w,
        "| draft, every action of the new bundle variant: the same plus `ct_x` (F:441-443) | {} | {} | {} |",
        thousands(hyb),
        megabytes(hyb * 100_000),
        megabytes(hyb * MAX_ACTIONS_PER_DAY)
    )
    .unwrap();
    writeln!(w, "| ratio | {:.2} | | |\n", hyb as f64 / conv as f64).unwrap();
    writeln!(
        w,
        "- The sizes are the lengths of `HybridOutput::compact_conventional()` and \
         `HybridOutput::compact_hybrid()`. The draft defines no wire format for compact data; \
         these are the fields it names, one after another, with no framing.\n\
         - The second row does not depend on how many payments are hybrid: a conventional \
         output of the new variant carries 1,088 random bytes in the same field (F:429-431).\n\
         - Cross-check of the first row: ZIP 218 gives \"169 MB bandwidth\" per day as the \
         worst case for a light client under its limits.\n\
         - Megabytes are 10^6 bytes. Compact block headers (90 bytes per block in ZIP 218) and \
         transport overhead are not included.\n"
    )
    .unwrap();

    writeln!(
        w,
        "## CPU: trial decryption of one day at the maximum, one viewing key, one thread\n"
    )
    .unwrap();
    write!(w, "| |").unwrap();
    for r in runs {
        write!(w, " `{}` |", r.label).unwrap();
    }
    writeln!(w).unwrap();
    write!(w, "|---|").unwrap();
    for _ in runs {
        write!(w, "---|").unwrap();
    }
    writeln!(w).unwrap();
    write!(w, "| CPU |").unwrap();
    for r in runs {
        write!(w, " {} |", r.cpu).unwrap();
    }
    writeln!(w).unwrap();
    write!(w, "| Recorded (UTC) |").unwrap();
    for r in runs {
        write!(w, " {} |", r.date).unwrap();
    }
    writeln!(w).unwrap();
    for (label, trial) in TRIALS {
        write!(w, "| {label} |").unwrap();
        for r in runs {
            let cell = trial(&r.median)
                .map(|ns| duration(ns, MAX_ACTIONS_PER_DAY))
                .unwrap_or_else(|| "not in this run".into());
            write!(w, " {cell} |").unwrap();
        }
        writeln!(w).unwrap();
    }
    write!(w, "| **the same rows per 100,000 actions, in order** |").unwrap();
    for r in runs {
        let cells: Vec<String> = TRIALS
            .iter()
            .map(|(_, trial)| {
                trial(&r.median)
                    .map(|ns| format!("{:.1}", ns * 100_000.0 / 1e9))
                    .unwrap_or_else(|| "n/a".into())
            })
            .collect();
        write!(w, " {} s |", cells.join(" / ")).unwrap();
    }
    writeln!(w).unwrap();
    writeln!(
        w,
        "\n- Each cell is the recorded median time of one failed trial, in the row named, \
         times {} actions. Per-trial times and their ratios are in `TABLE.md`.\n\
         - One viewing key. ZIP 218 counts \"2.3M trial decrypts per day\" for its worst case, \
         which matches two trials per action.\n\
         - A wallet with a hybrid key makes the hybrid attempt on every output of the new \
         variant \"without using conventional decryption to gate\" it (F:431-433); if it also \
         holds ordinary viewing keys, their cost today is added to the draft rows, not \
         replaced by them.\n\
         - The hybrid rows have no batched counterpart in this repository, so the distance \
         between the first row and the draft rows includes what batching saves.\n\
         - Every row is full note decryption. The draft leaves compact-prefix scanning to \
         \"a separately specified integration\" (F:415-416), so how a light wallet would run \
         the hybrid trial on compact data is not defined yet.\n\
         - The last row is an experiment of this repository with no security analysis \
         (`FINDINGS.md`, U-12).",
        thousands(MAX_ACTIONS_PER_DAY)
    )
    .unwrap();
    o
}

pub fn print(dirs: &[String]) -> ExitCode {
    if dirs.is_empty() {
        eprintln!("usage: xiphos-bench --impact <measurement-directory>...");
        return ExitCode::from(2);
    }
    let mut runs = Vec::new();
    for dir in dirs {
        match load(dir) {
            Ok(run) => runs.push(run),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
    }
    print!("{}", render(&runs));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_constants() {
        assert_eq!(SECONDS_PER_DAY / TARGET_SPACING_ZIP_218, 3_456);
        assert_eq!(MAX_ACTIONS_PER_DAY, 1_140_480);
        assert_eq!(SECONDS_PER_DAY / TARGET_SPACING_ZIP_223, 4_320);
    }

    #[test]
    fn sizes_come_from_serialization() {
        let sizes = compact_sizes();
        assert_eq!(sizes.conventional, 148);
        assert_eq!(sizes.hybrid, 148 + 1_088);
    }

    #[test]
    fn formatting() {
        assert_eq!(thousands(1_140_480), "1,140,480");
        assert_eq!(thousands(148), "148");
        // 148 bytes x 1,140,480 actions: the figure ZIP 218 rounds to 169 MB.
        assert_eq!(megabytes(148 * 1_140_480), "168.8 MB");
        assert_eq!(megabytes(1_236 * 1_140_480), "1,409.6 MB");
        assert_eq!(duration(55_000.0, 1_140_480), "62.7 s");
        assert_eq!(duration(919_000.0, 1_140_480), "1,048 s (17.5 min)");
    }

    /// The committed file is what the generator prints for the committed measurements.
    #[test]
    fn committed_impact_is_current() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/measurements");
        let mut dirs: Vec<String> = std::fs::read_dir(root)
            .expect("docs/measurements exists")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.join("trial-decryption.json").is_file())
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        dirs.sort();
        let runs: Vec<Run> = dirs.iter().map(|d| load(d).expect("loads")).collect();
        let committed =
            std::fs::read_to_string(format!("{root}/IMPACT.md")).expect("IMPACT.md exists");
        assert_eq!(
            render(&runs),
            committed,
            "run `make impact` and commit the result"
        );
    }
}
