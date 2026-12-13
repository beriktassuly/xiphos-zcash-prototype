//! Turns the Valgrind logs of one run into a short table: for every check, the distinct places
//! where a branch or an address depended on a secret.

use std::{collections::BTreeMap, fs, path::Path, process::ExitCode};

/// What a check is expected to produce.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// No report. A report fails the run.
    Clean,
    /// At least one report. Silence fails the run: it would mean the harness sees nothing.
    MustReport,
    /// Reports are recorded and do not affect the result.
    Diagnostic,
}

impl Expect {
    pub fn label(self) -> &'static str {
        match self {
            Expect::Clean => "clean",
            Expect::MustReport => "must-report",
            Expect::Diagnostic => "diagnostic",
        }
    }
}

/// Crates whose frames are worth naming next to the innermost frame of a report: the first
/// frame, from the inside out, that is a function of one of these.
const KNOWN: &[&str] = &[
    "xiphos_zcash::",
    "xiphos::",
    "kopis::",
    "zcash_note_encryption::",
    "orchard::",
    "sinsemilla::",
    "pasta_curves::",
    "halo2_poseidon::",
    "chacha20poly1305::",
    "poly1305::",
    "chacha20::",
    "blake2b_simd::",
    "group::",
    "subtle::",
    "ff::",
];

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    kind: &'static str,
    innermost: String,
    named: String,
}

struct Parsed {
    /// Distinct sites and how many Valgrind contexts fell on each.
    sites: BTreeMap<Site, usize>,
    /// `(errors, contexts)` from Valgrind's own summary line.
    summary: Option<(u64, u64)>,
    finished: bool,
}

/// The text of a Valgrind line after its `==PID== ` prefix, if it has one.
fn payload(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("==")?;
    let end = rest.find("==")?;
    if !rest[..end].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(
        rest[end + 2..]
            .strip_prefix(' ')
            .unwrap_or(&rest[end + 2..]),
    )
}

/// `function (file:line)` out of `   at 0x1234: function (file:line)`.
fn frame(text: &str) -> Option<&str> {
    let t = text.trim_start();
    let t = t.strip_prefix("at ").or_else(|| t.strip_prefix("by "))?;
    Some(t.split_once(": ").map_or(t, |(_, f)| f))
}

/// Whether a frame's function is a path into one of the [`KNOWN`] crates. Inlined generic
/// helpers such as `from<pasta_curves::fields::fq::Fq>` mention a crate only as a type
/// argument and do not count: the frame worth showing is the one that called them.
fn is_named(frame: &str) -> bool {
    let path = frame.trim_start_matches(['<', '&']);
    KNOWN.iter().any(|k| path.starts_with(k))
}

fn parse(log: &str, check: &str) -> Parsed {
    let mut sites = BTreeMap::new();
    let mut summary = None;
    let finished = log.lines().any(|l| l == format!("finished {check}"));

    let mut lines = log.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(text) = payload(line) else { continue };

        if let Some(rest) = text.strip_prefix("ERROR SUMMARY: ") {
            // "N errors from M contexts (suppressed: ...)"
            let mut words = rest.split_whitespace();
            let errors = words.next().and_then(|w| w.parse().ok());
            let contexts = words.nth(2).and_then(|w| w.parse().ok());
            if let (Some(e), Some(c)) = (errors, contexts) {
                summary = Some((e, c));
            }
            continue;
        }

        let kind = if text.starts_with("Conditional jump or move depends on uninitialised") {
            "branch"
        } else if text.starts_with("Use of uninitialised value") {
            "address"
        } else if text.starts_with("Syscall param") && text.contains("uninitialised") {
            "syscall"
        } else {
            continue;
        };

        // The frames of the error itself, up to the blank line or the origin section.
        let mut frames = Vec::new();
        while let Some(next) = lines.peek() {
            match payload(next).and_then(frame) {
                Some(f) => {
                    frames.push(f.to_string());
                    lines.next();
                }
                None => break,
            }
        }
        let innermost = frames.first().cloned().unwrap_or_else(|| "?".into());
        let named = frames
            .iter()
            .find(|f| is_named(f))
            .cloned()
            .unwrap_or_else(|| "?".into());
        *sites
            .entry(Site {
                kind,
                innermost,
                named,
            })
            .or_insert(0) += 1;
    }

    Parsed {
        sites,
        summary,
        finished,
    }
}

/// The file a check's log is written to by `scripts/ct-xiphos.sh`.
fn log_name(check: &str) -> String {
    format!("{}.log", check.replace('/', "-"))
}

pub fn run<'a>(dir: &str, checks: impl Iterator<Item = (&'a str, Expect)>) -> ExitCode {
    let mut failed = false;
    let mut overview = Vec::new();
    let mut details = String::new();

    for (check, expect) in checks {
        let path = Path::new(dir).join(log_name(check));
        let Ok(log) = fs::read_to_string(&path) else {
            overview.push(format!("{check:<32} {:<12} MISSING LOG", expect.label()));
            failed = true;
            continue;
        };
        let parsed = parse(&log, check);
        let Some((errors, contexts)) = parsed.summary else {
            overview.push(format!(
                "{check:<32} {:<12} NO VALGRIND SUMMARY",
                expect.label()
            ));
            failed = true;
            continue;
        };
        if !parsed.finished {
            overview.push(format!("{check:<32} {:<12} DID NOT FINISH", expect.label()));
            failed = true;
            continue;
        }

        let verdict = match (expect, contexts) {
            (Expect::Clean, 0) => "PASS (no report)",
            (Expect::Clean, _) => {
                failed = true;
                "FAIL (expected no report)"
            }
            (Expect::MustReport, 0) => {
                failed = true;
                "FAIL (expected a report)"
            }
            (Expect::MustReport, _) => "PASS (reported, as it must)",
            (Expect::Diagnostic, _) => "recorded",
        };
        overview.push(format!(
            "{check:<32} {:<12} {contexts:>4} contexts {errors:>6} errors {:>3} sites  {verdict}",
            expect.label(),
            parsed.sites.len(),
        ));

        if !parsed.sites.is_empty() {
            details.push_str(&format!("\n## {check}\n\n"));
            for (site, n) in &parsed.sites {
                details.push_str(&format!("{n:>4} x {:<7} {}\n", site.kind, site.innermost));
                if site.named != site.innermost {
                    details.push_str(&format!("               in {}\n", site.named));
                }
            }
        }
    }

    println!("check                            expectation  result");
    for line in &overview {
        println!("{line}");
    }
    println!();
    println!(
        "A context is one distinct call stack Valgrind reported; a site is one distinct innermost\n\
         frame. `branch` is a conditional jump that depended on a secret, `address` a memory\n\
         access whose address did. The full logs are next to this file."
    );
    print!("{details}");
    println!();
    if failed {
        println!("=== ct-xiphos: FAIL ===");
        ExitCode::FAILURE
    } else {
        println!("=== ct-xiphos: PASS (expectations met; see the recorded sites above) ===");
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
==42== Memcheck, a memory error detector
==42== Command: xiphos-ct run demo/check
==42==
running demo/check
==42== Conditional jump or move depends on uninitialised value(s)
==42==    at 0x1: from<pasta_curves::fields::fq::Fq> (src/lib.rs:663)
==42==    by 0x1: xiphos_zcash::kdf::ka_agree (kdf.rs:39)
==42==    by 0x2: main (main.rs:1)
==42==  Uninitialised value was created by a client request
==42==    at 0x3: xiphos_ct_make_undefined (shim.c:16)
==42==    by 0x4: main (main.rs:1)
==42==
==42== Use of uninitialised value of size 8
==42==    at 0x5: s_generator (lib.rs:94)
==42==    by 0x5: sinsemilla::HashDomain::hash (lib.rs:120)
==42==
==42== Use of uninitialised value of size 8
==42==    at 0x5: s_generator (lib.rs:94)
==42==    by 0x6: sinsemilla::CommitDomain::commit (lib.rs:200)
==42==
finished demo/check
==42== ERROR SUMMARY: 7 errors from 3 contexts (suppressed: 0 from 0)
";

    #[test]
    fn parses_a_valgrind_log() {
        let parsed = parse(LOG, "demo/check");
        assert!(parsed.finished);
        assert_eq!(parsed.summary, Some((7, 3)));
        let sites: Vec<_> = parsed.sites.iter().collect();
        assert_eq!(sites.len(), 3);
        // Sorted by kind, then frame: the two address reports first.
        assert_eq!(sites[0].0.kind, "address");
        assert_eq!(sites[0].0.innermost, "s_generator (lib.rs:94)");
        assert_eq!(
            sites[0].0.named,
            "sinsemilla::CommitDomain::commit (lib.rs:200)"
        );
        assert_eq!(
            sites[1].0.named,
            "sinsemilla::HashDomain::hash (lib.rs:120)"
        );
        assert_eq!(sites[2].0.kind, "branch");
        assert_eq!(sites[2].0.named, "xiphos_zcash::kdf::ka_agree (kdf.rs:39)");
        // The frames of the origin section are not frames of the error.
        assert!(
            sites
                .iter()
                .all(|(s, _)| !s.innermost.contains("make_undefined"))
        );
    }

    #[test]
    fn notices_a_check_that_did_not_finish_or_has_no_summary() {
        let cut = LOG.replace("finished demo/check\n", "");
        assert!(!parse(&cut, "demo/check").finished);
        let no_summary: String = LOG
            .lines()
            .filter(|l| !l.contains("ERROR SUMMARY"))
            .collect();
        assert_eq!(parse(&no_summary, "demo/check").summary, None);
    }

    #[test]
    fn log_names() {
        assert_eq!(log_name("xiphos/decap"), "xiphos-decap.log");
    }
}
