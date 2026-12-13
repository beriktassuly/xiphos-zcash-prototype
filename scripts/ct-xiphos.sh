#!/usr/bin/env bash
# Runs the constant-time harness (crates/xiphos-ct) under Valgrind's Memcheck and summarises
# what it reports.
#
#   scripts/ct-xiphos.sh [--backend native|serial] [--out DIR]
#
# Modelled on vendor/kopis/ct-check.sh. Differences: every check runs in its own process, so
# that each has its own log; and some checks are expected to report, because they exercise
# third-party note-decryption code that was never meant to hide whether a trial succeeds. The
# summary says which is which. The script fails if
#   * the negative control is not detected (the harness would then be blind),
#   * a check that must be clean reports anything, or a control that must report is silent,
#   * a check crashes or its log is incomplete.
#
# Requires Valgrind with its headers (Debian/Ubuntu: `sudo apt-get install valgrind`).
set -euo pipefail

cd "$(dirname "$0")/.."

BACKEND=native
OUT=artifacts/ct
while [[ $# -gt 0 ]]; do
    case "$1" in
        --backend) BACKEND="${2:?--backend needs a value}"; shift 2 ;;
        --out) OUT="${2:?--out needs a value}"; shift 2 ;;
        -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "ct-xiphos.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
done

if ! command -v valgrind >/dev/null 2>&1; then
    echo "ct-xiphos.sh: valgrind not found (Debian/Ubuntu: sudo apt-get install valgrind)" >&2
    exit 2
fi

# The instruction set to compile for, as in the upstream script: wide enough that the AVX2
# backend of Kopis is compiled in and selected, and no wider than Valgrind's decoder handles.
case "$(uname -m)" in
    x86_64|amd64) MARCH="-C target-cpu=x86-64-v3" ;;
    *) MARCH="" ;;
esac
case "$BACKEND" in
    native) FLAGS="$MARCH" ;;
    serial) FLAGS="$MARCH --cfg kopis_backend=\"serial\"" ;;
    *) echo "ct-xiphos.sh: unknown backend '$BACKEND' (want native or serial)" >&2; exit 2 ;;
esac
export RUSTFLAGS="${RUSTFLAGS:-} $FLAGS"

# A target directory of its own: these flags differ from an ordinary build, and sharing the
# directory would rebuild everything on every switch.
export CARGO_TARGET_DIR="target/ct-$BACKEND"
BIN="$CARGO_TARGET_DIR/ct/xiphos-ct"
LOGS="$OUT/xiphos-$BACKEND"
SUMMARY="$OUT/xiphos-$BACKEND-summary.txt"

rm -f "$BIN"
rm -rf "$LOGS"
mkdir -p "$LOGS"

echo "==> building xiphos-ct (backend: $BACKEND; RUSTFLAGS:$RUSTFLAGS)"
cargo build --locked --profile ct -p xiphos-ct
[[ -x "$BIN" ]] || { echo "ct-xiphos.sh: $BIN was not produced" >&2; exit 2; }

VG=(
    valgrind
    --tool=memcheck
    --leak-check=no
    --track-origins=yes
    --num-callers=50
    # Report every distinct call stack; the default stops giving detail after a while.
    --error-limit=no
)

echo "==> negative control"
set +e
"${VG[@]}" --error-exitcode=1 "$BIN" selftest >"$LOGS/selftest.log" 2>&1
STATUS=$?
set -e
if [[ $STATUS -eq 1 ]] \
    && grep -q "Conditional jump or move depends on uninitialised value" "$LOGS/selftest.log" \
    && grep -q "Use of uninitialised value of size" "$LOGS/selftest.log"; then
    echo "PASS: the harness detects a secret-dependent branch and a secret-dependent load"
else
    cat "$LOGS/selftest.log"
    echo "ct-xiphos.sh: FAIL: the negative control was not detected; nothing below would mean anything" >&2
    exit 1
fi

echo "==> running the checks under valgrind"
"$BIN" list | while read -r NAME EXPECT; do
    LOG="$LOGS/${NAME//\//-}.log"
    printf '    %-32s %s\n' "$NAME" "($EXPECT)"
    set +e
    "${VG[@]}" "$BIN" run "$NAME" >"$LOG" 2>&1
    STATUS=$?
    set -e
    # Without --error-exitcode Valgrind returns the program's own status: non-zero here means
    # the check itself failed (an assertion, a crash), not that Valgrind reported something.
    if [[ $STATUS -ne 0 ]]; then
        tail -n 40 "$LOG"
        echo "ct-xiphos.sh: FAIL: check '$NAME' exited with status $STATUS" >&2
        exit 1
    fi
done

echo "==> summary"
{
    echo "ct-xiphos summary"
    echo "backend:  $BACKEND"
    echo "rustflags:$RUSTFLAGS"
    echo "valgrind: $(valgrind --version)"
    echo "rustc:    $(rustc --version)"
    echo "commit:   $(git rev-parse --verify --quiet HEAD 2>/dev/null || echo unknown)$(if [ -n "$(git status --porcelain 2>/dev/null)" ]; then echo ' (with uncommitted changes)'; fi)"
    echo
} >"$SUMMARY"
set +e
"$BIN" summarize "$LOGS" >>"$SUMMARY"
STATUS=$?
set -e
cat "$SUMMARY"
exit $STATUS
