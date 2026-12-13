#!/usr/bin/env bash
# Prints the facts needed to interpret a benchmark or constant-time log: what machine, what
# compiler, what revision. No secrets, no environment dump.
set -euo pipefail

echo "date_utc:      $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_commit:    $(git rev-parse --verify --quiet HEAD 2>/dev/null || echo 'none (no commit yet)')"
echo "git_dirty:     $(if [ -z "$(git status --porcelain 2>/dev/null)" ]; then echo no; else echo yes; fi)"
echo "kernel:        $(uname -srm)"
echo "cpu:           $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//' || echo unknown)"
echo "cpu_count:     $(nproc 2>/dev/null || echo unknown)"
echo "cpu_flags:     $(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null | tr ' ' '\n' | grep -E '^(avx2|bmi2|sha_ni|avx512f|gfni)$' | sort | tr '\n' ' ' | sed 's/ $//' || true)"
echo "rustc:         $(rustc --version)"
echo "cargo:         $(cargo --version)"
echo "valgrind:      $(valgrind --version 2>/dev/null || echo 'not installed')"
