# Vendored code

## `kopis/` — the Kopis KEM

| | |
|---|---|
| Upstream | <https://github.com/rozbb/kopis-rs> |
| Commit | `86094b47dbffb57c0d6230fb98897af363dfef57` (2026-11-29, crate version 0.1.0) |
| Author | Michael Rosenberg |
| Licence | MIT OR Apache-2.0 (`kopis/LICENSE-MIT`, `kopis/LICENSE-APACHE`, `kopis/LICENSE-3RD-PARTY.txt`) |
| Local changes | one additive patch, [`patches/kopis/0001-hazmat.patch`](../patches/kopis/0001-hazmat.patch); see below |

Xiphos reuses Kopis's internal PKE functions, which upstream does not export. A dependency on
the published crate therefore cannot work, and the crate is carried in-tree so that one clone of
this repository at one commit is everything a reviewer needs.

### Local changes

`vendor/kopis` is upstream at the commit above with the patches in `patches/kopis/` applied in
name order. `scripts/check-vendor.sh --upstream` re-creates it that way and compares.

| Patch | What it does |
|---|---|
| `0001-hazmat.patch` | Adds a Cargo feature `hazmat`, off by default, and a new file `src/hazmat.rs` that re-exports, under that feature, the internal pieces Xiphos is built from: secret-vector generation, public-key derivation for a given matrix seed, public-key hashing and (de)serialization, and the PKE encryption and decryption functions. Two `#[cfg(feature = "hazmat")]` hooks are added to `src/lib.rs` and `src/pke.rs`. No existing line of upstream code is changed or removed, and without the feature the crate compiles exactly as upstream's. |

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
scripts/check-vendor.sh              # offline: all 54 files match vendor/kopis.sha256
scripts/check-vendor.sh --upstream   # network: equal to upstream at the commit above plus patches/kopis/
```

### What upstream's assurances do and do not cover

Upstream proves in Lean that its Rust code matches the C2SP Kopis specification, and checks
constant-time behaviour with Valgrind taint tracking and an instruction scan. Those results are
about **Kopis as shipped upstream**. They do not extend to:

* the Xiphos construction in this repository (diversified keys, ciphertext-bound key
  derivation, closure-based decapsulation with a deferred re-encryption check);
* the patched copy of the crate. The Lean proofs were produced from upstream's sources; the
  code compiled here additionally contains `src/hazmat.rs`. The patch only adds wrappers around
  functions upstream already has, but nobody has re-run the proofs on it, and the wrappers
  themselves (for example `hazmat::derive_public_key`, which repeats the last steps of
  upstream's key generation with a caller-supplied matrix seed) are covered by tests only.

`make kopis-ct` re-runs upstream's Valgrind harness on this copy as a baseline. That harness
exercises Kopis key generation, encapsulation and decapsulation; it does not call anything in
`hazmat`.
