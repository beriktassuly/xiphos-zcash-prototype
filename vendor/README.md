# Vendored code

## `kopis/` — the Kopis KEM

| | |
|---|---|
| Upstream | <https://github.com/rozbb/kopis-rs> |
| Commit | `86094b47dbffb57c0d6230fb98897af363dfef57` (2026-11-29, crate version 0.1.0) |
| Author | Michael Rosenberg |
| Licence | MIT OR Apache-2.0 (`kopis/LICENSE-MIT`, `kopis/LICENSE-APACHE`, `kopis/LICENSE-3RD-PARTY.txt`) |
| Local changes | none at this stage; any future change is a patch file under `patches/kopis/` |

Xiphos reuses Kopis's internal PKE functions, which upstream does not export. A dependency on
the published crate therefore cannot work, and the crate is carried in-tree so that one clone of
this repository at one commit is everything a reviewer needs.

### What is vendored

Exactly the paths listed in `UPSTREAM_PATHS` in `scripts/check-vendor.sh`: the crate sources,
manifest and lockfile, build script, benchmarks, the constant-time harness (`ct-check/`,
`ct-check.sh`), the licence files, and the known-answer tests with their three vector files.

### What is left out

| Upstream path | Why |
|---|---|
| `lean/` | The Lean proofs and Aeneas output (6 MB). They certify upstream's crate; they are not rebuilt here. |
| `tests/intrinsics_vectors.jsonl`, `tests/neon_intrinsics_vectors.jsonl` | 20 MB of vectors for the Lean models of SIMD intrinsics. |
| `.github/`, `.gitattributes`, `.gitignore`, `AGENTS.md` | Upstream repository tooling. |

Because the two SIMD-model vector files are absent, the library unit tests
`avx2::intrinsics_vectors` and `neon::intrinsics_vectors` cannot run from this copy. This
repository runs upstream's known-answer tests (`--test known_answer_tests`) and its own
(`crates/xiphos/tests/kopis_kat.rs`).

### How to check it

```sh
scripts/check-vendor.sh              # offline: all 53 files match vendor/kopis.sha256
scripts/check-vendor.sh --upstream   # network: byte-for-byte equal to upstream at the commit above
```

### What upstream's assurances do and do not cover

Upstream proves in Lean that its Rust code matches the C2SP Kopis specification, and checks
constant-time behaviour with Valgrind taint tracking and an instruction scan. Those results are
about **Kopis as shipped upstream**. They do not extend to:

* the Xiphos construction in this repository (diversified keys, ciphertext-bound key
  derivation, closure-based decapsulation with a deferred re-encryption check);
* any patched copy of the crate — once a patch under `patches/kopis/` exists, the Lean proofs
  no longer describe the code that is compiled, even if the patch only adds an export.

`make kopis-ct` re-runs upstream's Valgrind harness on this copy as a baseline.
