//! `make demo` must succeed: this runs the same binary (in the test profile) and checks that
//! it exits successfully, that every step is there, and that no check failed.

use std::process::Command;

#[test]
fn demo_runs_and_every_check_holds() {
    let out = Command::new(env!("CARGO_BIN_EXE_xiphos-demo"))
        .output()
        .expect("the demo binary runs");
    let stdout = String::from_utf8(out.stdout).expect("UTF-8 output");
    assert!(
        out.status.success(),
        "exit status {:?}\n{stdout}",
        out.status
    );

    for step in ["[1/5]", "[2/5]", "[3/5]", "[4/5]", "[5/5]"] {
        assert!(stdout.contains(step), "step {step} is missing\n{stdout}");
    }
    assert!(
        stdout.contains("All 5 steps passed (12 checks)."),
        "{stdout}"
    );
    assert!(!stdout.contains("FAIL"), "{stdout}");
    assert_eq!(stdout.matches("  ok    ").count(), 12, "{stdout}");
    // Short enough to read in one screen recording.
    assert!(
        stdout.lines().count() <= 45,
        "{} lines",
        stdout.lines().count()
    );
    // The two figures of step 1 are the ones FINDINGS F-08 reports.
    assert!(stdout.contains("1,700 characters") && stdout.contains("106 characters"));
}
