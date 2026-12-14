# Entry points for people and for CI. Every target runs from the repository root.
#
#   make check     the one command to verify this repository (offline after dependencies
#                  and the CCTV submodule are fetched)

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

# Keep in sync with rust-toolchain.toml and .github/workflows/ci.yml.
TOOLCHAIN := 1.97.0
ARTIFACTS := artifacts

.PHONY: help toolchain submodules check test vendor-check vendor-check-upstream lint \
        vectors vectors-check kopis-ct kopis-bench ct bench measurements impact demo \
        diff-orders env-report clean

help:
	@echo "make check                  run every test (the command for reviewers and judges)"
	@echo "make demo                   the prototype in five checked steps (no network)"
	@echo "make lint                   rustfmt and clippy on this repository's own crates"
	@echo "make vectors                regenerate vectors/ (a no-op unless the generator changed)"
	@echo "make toolchain              install the pinned Rust toolchain ($(TOOLCHAIN))"
	@echo "make vendor-check-upstream  compare vendor/kopis with upstream kopis-rs (needs network)"
	@echo "make bench                  cost of one trial decryption, conventional and hybrid -> $(ARTIFACTS)/bench"
	@echo "make measurements           regenerate docs/measurements/TABLE.md from the recorded runs"
	@echo "make impact                 regenerate docs/measurements/IMPACT.md: a day of chain for a wallet"
	@echo "make diff-orders            long run of the drafted-order / deferred-order comparison"
	@echo "make ct                     Valgrind check of Xiphos and of note decryption -> $(ARTIFACTS)/ct"
	@echo "make kopis-ct               Kopis constant-time baseline under Valgrind -> $(ARTIFACTS)/ct"
	@echo "make kopis-bench            Kopis-768 benchmark baseline -> $(ARTIFACTS)/bench"
	@echo "make clean                  remove build output and $(ARTIFACTS)/"

toolchain:
	rustup toolchain install $(TOOLCHAIN) --profile minimal --component clippy --component rustfmt

# C2SP/CCTV is a submodule because that repository carries no licence file: we use its vectors
# unmodified and do not redistribute them.
submodules:
	@if [ ! -f third_party/cctv/kopis/test_vectors_kopis768.jsonl ]; then \
		echo "fetching the C2SP/CCTV submodule"; \
		git submodule update --init third_party/cctv; \
	fi

check: submodules vendor-check vectors-check test
	@echo
	@echo "=== make check: PASS ==="

test:
	cargo test --locked --workspace
	cargo test --locked --manifest-path vendor/kopis/Cargo.toml --test known_answer_tests

vendor-check:
	scripts/check-vendor.sh

vendor-check-upstream:
	scripts/check-vendor.sh --upstream

# The Xiphos test vectors are a pure function of crates/xiphos-vectors. `make vectors` rewrites
# them; `make check` verifies the checksum here and, in the test suite, that the committed file
# is byte-for-byte what the generator produces and that every vector behaves as it says.
vectors:
	cargo run --locked --quiet --package xiphos-vectors -- xiphos768 > vectors/xiphos768.json.tmp
	mv vectors/xiphos768.json.tmp vectors/xiphos768.json
	cargo run --locked --quiet --package xiphos-vectors -- hybrid-orchard > vectors/hybrid-orchard.json.tmp
	mv vectors/hybrid-orchard.json.tmp vectors/hybrid-orchard.json
	cd vectors && sha256sum xiphos768.json hybrid-orchard.json > SHA256SUMS
	@cat vectors/SHA256SUMS

vectors-check:
	cd vectors && sha256sum --check --strict SHA256SUMS

lint:
	cargo fmt --check --package xiphos --package xiphos-zcash --package xiphos-vectors \
		--package xiphos-bench --package xiphos-ct --package xiphos-demo
	cargo clippy --locked --workspace --all-targets -- -D warnings

env-report:
	@mkdir -p $(ARTIFACTS)
	scripts/env-report.sh > $(ARTIFACTS)/env.txt
	@cat $(ARTIFACTS)/env.txt

# Baselines for the vendored Kopis crate, using upstream's own harnesses. They say what Kopis
# does on this machine; they are NOT statements about Xiphos, which upstream does not cover.
kopis-ct: env-report
	@mkdir -p $(ARTIFACTS)/ct
	cd vendor/kopis && ./ct-check.sh --selftest --no-scan 2>&1 | tee ../../$(ARTIFACTS)/ct/kopis-selftest.log
	cd vendor/kopis && ./ct-check.sh --backend native --no-scan 2>&1 | tee ../../$(ARTIFACTS)/ct/kopis-native.log
	cd vendor/kopis && ./ct-check.sh --backend serial --no-scan 2>&1 | tee ../../$(ARTIFACTS)/ct/kopis-serial.log

kopis-bench: env-report
	@mkdir -p $(ARTIFACTS)/bench
	cd vendor/kopis && cargo bench --locked --bench all -- kopis768 2>&1 | tee ../../$(ARTIFACTS)/bench/kopis768-baseline.txt

# What the draft costs a scanning wallet: one trial decryption, conventional and hybrid,
# successful and failed. One process, one build, fixed inputs.
bench: env-report
	@mkdir -p $(ARTIFACTS)/bench
	cargo build --locked --release --package xiphos-bench
	target/release/xiphos-bench --json $(ARTIFACTS)/bench/trial-decryption.json 2>&1 | tee $(ARTIFACTS)/bench/trial-decryption.txt

# Recorded runs, side by side. Every directory under docs/measurements/ that holds a
# trial-decryption.json becomes one column. FINDINGS.md quotes this table instead of numbers
# copied by hand.
measurements:
	cargo build --locked --release --package xiphos-bench
	target/release/xiphos-bench --table $$(for d in docs/measurements/*/; do [ -f "$$d/trial-decryption.json" ] && printf '%s ' "$${d%/}"; done) > docs/measurements/TABLE.md.tmp
	mv docs/measurements/TABLE.md.tmp docs/measurements/TABLE.md
	@cat docs/measurements/TABLE.md

# A day of chain for a scanning wallet, today and under the draft: bandwidth from serialized
# sizes, CPU time from the recorded runs, load from cited consensus constants. Arithmetic
# only; nothing is measured here.
impact:
	cargo build --locked --release --package xiphos-bench
	target/release/xiphos-bench --impact $$(for d in docs/measurements/*/; do [ -f "$$d/trial-decryption.json" ] && printf '%s ' "$${d%/}"; done) > docs/measurements/IMPACT.md.tmp
	mv docs/measurements/IMPACT.md.tmp docs/measurements/IMPACT.md
	@cat docs/measurements/IMPACT.md

# The prototype in five steps, each checked as it is printed. No network, no chain.
demo:
	cargo build --locked --release --quiet --package xiphos-demo
	target/release/xiphos-demo

# The drafted order of hybrid note decryption and the experimental deferred order, compared
# on generated outputs (fixed seed). `make check` runs a short pass of the same test in a
# debug build; this is the long one. Agreement is functional and no security argument.
DIFF_CASES ?= 200000
diff-orders:
	@mkdir -p $(ARTIFACTS)
	XIPHOS_DIFF_CASES=$(DIFF_CASES) cargo test --locked --release --package xiphos-zcash \
		--test diff_orders -- --nocapture drafted_and_deferred_orders_agree 2>&1 | tee $(ARTIFACTS)/diff-orders.txt

# Secret-dependent branches and memory accesses, by Valgrind taint tracking. The Xiphos checks
# must be clean; the note-decryption checks record what third-party code does. Both Kopis
# backends are run, because they are different machine code.
ct: env-report
	scripts/ct-xiphos.sh --backend native --out $(ARTIFACTS)/ct
	scripts/ct-xiphos.sh --backend serial --out $(ARTIFACTS)/ct

clean:
	cargo clean
	cargo clean --manifest-path vendor/kopis/Cargo.toml
	rm -rf $(ARTIFACTS)
