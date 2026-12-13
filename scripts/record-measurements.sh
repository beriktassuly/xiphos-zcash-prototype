#!/usr/bin/env bash
# Copies the output of one run of `make bench` and `make ct` into docs/measurements/NAME/, so
# that it becomes a column of docs/measurements/TABLE.md (regenerate with `make measurements`).
#
#   scripts/record-measurements.sh NAME BENCH_DIR CT_DIR
#
# BENCH_DIR holds env.txt and bench/trial-decryption.{txt,json}; CT_DIR holds
# ct/xiphos-{native,serial}-summary.txt. For a local run both are `artifacts`; for a CI run
# they are the downloaded `bench` and `ct-check` artifacts.
#
# Only summaries are copied. The full Valgrind logs stay where they are.
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -ne 3 ]]; then
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi
NAME="$1"; BENCH="$2"; CT="$3"

if [[ ! "$NAME" =~ ^[a-z0-9][a-z0-9.-]*$ ]]; then
    echo "record-measurements.sh: NAME must be lower-case letters, digits, '.' and '-'" >&2
    exit 2
fi
for f in "$BENCH/env.txt" "$BENCH/bench/trial-decryption.txt" "$BENCH/bench/trial-decryption.json" \
         "$CT/ct/xiphos-native-summary.txt" "$CT/ct/xiphos-serial-summary.txt"; do
    [[ -f "$f" ]] || { echo "record-measurements.sh: missing $f" >&2; exit 1; }
done

DEST="docs/measurements/$NAME"
mkdir -p "$DEST"
# Trailing blanks are stripped so that the recorded files are stable under review tools.
for pair in \
    "$BENCH/env.txt:env.txt" \
    "$BENCH/bench/trial-decryption.txt:trial-decryption.txt" \
    "$BENCH/bench/trial-decryption.json:trial-decryption.json" \
    "$CT/ct/xiphos-native-summary.txt:ct-xiphos-native-summary.txt" \
    "$CT/ct/xiphos-serial-summary.txt:ct-xiphos-serial-summary.txt"; do
    sed 's/[[:space:]]*$//' "${pair%%:*}" > "$DEST/${pair##*:}"
done
echo "recorded $DEST:"
ls -1 "$DEST"
