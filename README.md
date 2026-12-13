# xiphos-zcash-prototype

An independent implementation, test vectors and measurements for two draft ZIPs:
**"Xiphos: Diversifiable Kopis"** and **"Full Post-Quantum Privacy"**
([zcash/zips PR #1499](https://github.com/zcash/zips/pull/1499), commit
[`b31d2534`](https://github.com/zcash/zips/tree/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips)).

> **Research prototype. No security claim.** The drafts themselves state that Xiphos and the
> hybrid KDF have not been analysed. Nothing here touches a network or real funds, and no key
> in this repository protects anything.

## 1. Project and team

| | |
|---|---|
| Project | xiphos-zcash-prototype |
| Team | Mukhammedali Beriktassuly (solo) |
| Event | Zcash Build Day, Astana, 19 December 2026 |
| Category | VI. Developer Tools & Infrastructure |
| Licence | MIT OR Apache-2.0 for everything written here; third-party material is listed in [`THIRD-PARTY.md`](THIRD-PARTY.md) |

## 2. Problem and solution

### The problem

A Zcash shielded note is delivered to its recipient by encrypting it on chain under a key
agreed with elliptic-curve Diffie-Hellman. The draft "Full Post-Quantum Privacy" explains the
consequence: if a recipient's address is known to an adversary who can break discrete
logarithms, that adversary can recover the incoming viewing key and see the payments to that
address
([`draft-str4d-full-pq-privacy.md:74-81`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md#L74-L81)).
The chain is public and permanent, so this includes payments made today.

The drafts propose a fix: hybrid note encryption that adds a post-quantum KEM, *Xiphos*, built
on the Kopis KEM and extended so that one secret key serves many diversified addresses.

The drafts are explicit about what is missing:

* there is no reference implementation
  ([`draft-str4d-xiphos.md:496`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-xiphos.md#L496),
  [`draft-str4d-full-pq-privacy.md:506-508`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md#L506-L508));
* independent test vectors are asked for
  ([`draft-str4d-full-pq-privacy.md:515-516`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md#L515-L516));
* the security analysis is "TBD"
  ([`draft-str4d-xiphos.md:338-340`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-xiphos.md#L338-L340)),
  and one cost is described as something that "remains to be measured"
  ([`draft-str4d-xiphos.md:419`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-xiphos.md#L419)).

### What this project contributes

For the authors of the drafts and for wallet developers who will have to implement them:

1. an implementation written from the draft text alone, so that ambiguities and omissions show
   up as concrete questions;
2. machine-readable test vectors, including vectors that a correct implementation must reject;
3. measurements of what the proposal costs a scanning wallet;
4. a list of findings, each tied to a line of the draft and to a test or a measurement
   ([`FINDINGS.md`](FINDINGS.md)).
5. an argument about the unlinkability of diversified keys, with its assumptions stated
   ([`docs/notes/`](docs/notes/README.md)).

It contributes to the Zcash ecosystem as protocol work and security research. It does not send
transactions: the drafts do not yet assign the transaction-format identifiers or activation
heights that would make that possible
([`draft-str4d-full-pq-privacy.md:447-448`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md#L447-L448)).

### What was found

Each line is an entry of [`FINDINGS.md`](FINDINGS.md), where it is tied to lines of the draft
and to a test or a recorded measurement. `confirmed` means reproduced by a test here;
`measured` means a number from `make bench` or `make ct`, recorded for a laptop (i5-8300H) and
for CI in [`docs/measurements/TABLE.md`](docs/measurements/TABLE.md).

| | Finding | Status |
|---|---|---|
| F-01 | Xiphos expands its secret key exactly as Kopis does, and Kopis publishes a value Xiphos must keep secret. One secret used both ways makes its diversified addresses linkable from public data. The draft does not say so. | `confirmed` |
| F-02 | A sender can easily make a ciphertext that the note decryption accepts and only Xiphos's final check rejects. An implementation that skips that check passes every honest-sender test; six test vectors here tell the two apart. | `confirmed` |
| F-03 | The outgoing viewing key cannot recover a hybrid note: `C^out` is built as before and no longer contains enough. Is that intended? An experimental `C^out` 32 bytes longer restores it. | `confirmed` |
| F-04 | A receiver whose Xiphos half belongs to another diversifier yields a payment the recipient's wallet rejects after decrypting it in full; the sender cannot tell. No 992-byte string is an invalid Xiphos public key, so the check the draft asks for has nothing to reject. | `confirmed` |
| F-05 | Xiphos adds about 30 µs to a failed trial decryption. Doing what the draft requires of a failed trial — the work of a successful one — adds about 850 µs more with the existing code, 520 to 560 µs with one note commitment. Today a failed trial takes 60 to 95 µs, depending on which code computes it; against the same classical code the model is 14 times, or 10 with one commitment (development machine; [`TABLE.md`](docs/measurements/TABLE.md) has every recorded one). | `measured` |
| F-06 | Under Valgrind taint tracking, this implementation of Xiphos shows no secret-dependent branch or memory access. The note-decryption steps the draft places inside the closure show 36, in the code wallets use today, including Sinsemilla's table lookup. | `measured` |
| F-07 | Sharing the ciphertext hash between viewing keys, which the draft says "remains to be measured", saves 7% of a decapsulation. | `measured` |
| F-08 | A Unified Address holding only a hybrid receiver is 1,700 characters; a conventional Orchard one is 106. | `confirmed` |
| U-12 | **Question to the authors, not a finding.** If the note checks run after Xiphos's validation instead of inside the closure, a failed trial costs the conventional trial plus Xiphos and nothing more (about 100 µs instead of about 950), and the two cases that must be indistinguishable are: same work, no report under Valgrind, less than a microsecond apart. Implemented and measured here as an experiment; **not analysed for security**. | `hypothesis` |

### Status

| Part | State at this commit |
|---|---|
| Kopis KEM underneath Xiphos: vendored `kopis-rs`, checked against two independent sets of known-answer vectors (upstream's and C2SP/CCTV's), all three parameter sets | **done** |
| Reproducible build: pinned toolchain, lockfiles, vendored-code integrity check, CI | **done** |
| Baselines for Kopis only: constant-time check under Valgrind, Kopis-768 benchmark | **done** (`make kopis-ct`, `make kopis-bench`) |
| Xiphos-768: diversified keys, encapsulation, closure-based decapsulation with the fallback path and the deferred re-encryption check ([`crates/xiphos`](crates/xiphos/src/kem.rs)) | **done**, tested; no report under Valgrind taint tracking on both Kopis backends |
| Test vectors for Xiphos-768, including ciphertexts that must be rejected although the enclosing decryption succeeds ([`vectors/`](vectors/README.md)) | **done** |
| `ivk^X`, the 96-byte hybrid IVK, the 1,035-byte hybrid receiver, `KDF^XOrchard`, hybrid encryption and decryption of Ironwood notes, on top of the `orchard` crate ([`crates/xiphos-zcash`](crates/xiphos-zcash/src/lib.rs)) | **done**, tested; the note-decryption closure is not constant-time |
| Recovery with an outgoing viewing key: as drafted, and an experimental variant with `m` in `C^out` that is **not part of the draft** ([`ovk.rs`](crates/xiphos-zcash/src/ovk.rs)) | **done** as a test of both variants |
| Test vectors for hybrid notes ([`vectors/hybrid-orchard.json`](vectors/README.md)) | **done** |
| Unified Address carrying the hybrid receiver, through the `zcash_address` crate ([`ua.rs`](crates/xiphos-zcash/src/ua.rs)) | **done** for the hybrid-only address; 1,700 characters against 106 (FINDINGS F-08) |
| Transaction format, Sapling, batch scanning | not done; out of scope of this prototype |
| Cost of one trial decryption, conventional and hybrid, successful and failed ([`crates/xiphos-bench`](crates/xiphos-bench/src/main.rs), `make bench`) | **done**; results in [`docs/measurements/`](docs/measurements/README.md) |
| Valgrind taint check: Xiphos must be clean, note decryption is recorded ([`crates/xiphos-ct`](crates/xiphos-ct/src/main.rs), `make ct`) | **done**; Xiphos clean on both Kopis backends, results in [`docs/measurements/`](docs/measurements/README.md) |
| **Experiment, not part of the draft:** note checks moved behind Xiphos's validation, with an authenticated decryption that selects instead of branching ([`deferred.rs`](crates/xiphos-zcash/src/deferred.rs)) | **done**: same answers as the drafted order, clean under Valgrind up to the release of the outcome, measured; no security analysis (FINDINGS U-12) |
| Findings | eight: five confirmed by tests, three measured; and one measured question to the authors (U-12); see [What was found](#what-was-found) |

## 3. Submitted version

| | |
|---|---|
| Repository | <https://github.com/beriktassuly/xiphos-zcash-prototype> |
| Submitted commit | the commit tagged `build-day-2026` |
| Specification followed | `zcash/zips` PR #1499 @ `b31d2534e9d2c3deb490affe4e124398962ae8bf` |

All pinned revisions are listed in [`docs/spec-pin.md`](docs/spec-pin.md).

## 4. Setup and testing

No node, no wallet, no funds and no keys are needed. After the dependencies are downloaded,
nothing uses the network.

**Requirements:** Linux on x86-64 (the only platform this has been run on), `git`, `make`,
`bash`, a C compiler, and [`rustup`](https://rustup.rs). Valgrind is needed only for `make ct` and `make kopis-ct`. A ready-made
environment is described in [`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json)
(GitHub Codespaces or any Dev Containers client).

```sh
git clone --recurse-submodules https://github.com/beriktassuly/xiphos-zcash-prototype
cd xiphos-zcash-prototype
make toolchain     # once: installs Rust 1.97.0, the version pinned in rust-toolchain.toml
make check         # everything a reviewer needs; ends with "=== make check: PASS ==="
```

What `make check` does:

| Step | What it establishes |
|---|---|
| `scripts/check-vendor.sh` | `vendor/kopis` is exactly the recorded 54 files |
| `sha256sum --check` in `vectors/` | the two vector files are the recorded ones |
| `cargo test --locked --workspace` | Kopis-512/768/1024 reproduce every vector of both vector sets: 8 honest, 6 tampered and 11 malformed vectors per set and parameter set, with the C2SP/CCTV files pinned by SHA-256; Kopis-768 has the key and ciphertext sizes the draft assumes. Xiphos-768: round trips over 64 key/diversifier pairs; the ciphertext equals the Kopis ciphertext for the same inputs while the key differs; 670 single-bit modifications of one ciphertext are all rejected, with an honest closure and with one that accepts anything; a ciphertext is bound to its diversified key. The vector file is byte-for-byte what its generator produces, and each of its 26 vectors behaves as it says through both decapsulation entry points. One 32-byte secret used both as a Kopis key and as a Xiphos key makes its diversified keys linkable from public values (finding F-01). Hybrid notes: `ivk^X` and `KDF^XOrchard` equal the drafted hashes written out independently; the recomputed key agreement and internal full viewing key agree with `orchard`; receivers are 1,035 bytes and parse back; notes round-trip in both scopes; neither half of the key opens a note alone; conventional trial decryption does not recognise a hybrid output; ten kinds of tampering are rejected; a receiver with mismatched halves gives a note that decrypts and is then rejected by Xiphos (F-04). Outgoing recovery: fails as drafted, succeeds given `m`, succeeds with `m` in `C^out` (F-03). The hybrid vector file is what its generator produces and each of its 22 vectors behaves as it says. The failed-trial cost model changes the work and never the answer; the Valgrind log parser reads a sample log correctly. The experimental deferred order gives the same answer as the drafted one on every scenario and note vector, and its selecting AEAD agrees with `chacha20poly1305` on nine lengths and every single-bit change. The hybrid-only Unified Address round-trips through `zcash_address`, has the four recorded lengths, and is rejected where the draft says it must be. The conventional trial decryption written with this repository's classical code, the benchmark's same-code baseline, agrees with `zcash_note_encryption` |
| `cargo test … vendor/kopis … known_answer_tests` | upstream's own known-answer tests pass on the vendored copy |

Optional:

```sh
make lint                    # rustfmt and clippy
make vectors                 # regenerate vectors/ from crates/xiphos-vectors (no change expected)
make vendor-check-upstream   # network: vendor/kopis equals upstream kopis-rs at the pinned commit
make bench                   # cost of one trial decryption, conventional and hybrid -> artifacts/bench/
make ct                      # Valgrind: Xiphos (must be clean) and note decryption  -> artifacts/ct/
make measurements            # regenerate docs/measurements/TABLE.md from the recorded runs
make kopis-ct                # Valgrind: Kopis constant-time baseline -> artifacts/ct/
make kopis-bench             # Kopis-768 benchmark baseline          -> artifacts/bench/
```

CI runs all of the above on every push and keeps the logs of the constant-time check and the
benchmark as downloadable artifacts
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## 5. Existing work and AI

**Work before Build Day.** All work in this repository started on 13 December 2026, which the
event rules allow; the commit history shows what was done when. Nothing was reused from the
author's earlier projects.

**Third-party code and data.** The Kopis KEM is the vendored `kopis-rs` crate by Michael
Rosenberg (MIT OR Apache-2.0) with one additive patch that exports the internal functions
Xiphos is built from ([`patches/kopis/0001-hazmat.patch`](patches/kopis/0001-hazmat.patch));
the per-vector test logic for Kopis is adapted from its known-answer test. Zcash keys, notes and commitments come from the `orchard` crate at a pinned
git revision and from `zcash_note_encryption`, as ordinary Cargo dependencies. The C2SP/CCTV vectors are a git submodule and are not redistributed. The
full list, with revisions and licences, is in [`THIRD-PARTY.md`](THIRD-PARTY.md) and
[`vendor/README.md`](vendor/README.md).

**AI assistance.** AI coding assistants were used extensively: they drafted most of the code,
tests, build and CI configuration and documentation from the author's specifications. The
author chose the project and its scope, made the design decisions, reviewed every change before
it was committed, and is responsible for the result. All code was reviewed by the author.

## 6. Privacy and limitations

**What the project handles.** Only public data: published test vectors and keys derived from
fixed public test patterns and labels. The hybrid vector file contains viewing keys of such
test accounts; they control nothing on any network. There are no private keys, seed phrases, API keys or
personal data in the repository, and the code never contacts a node or a wallet.

**What the proposal protects, and who it depends on.** The privacy properties under study come
from the draft protocol, not from this code: the hybrid scheme aims to hide the contents and
the recipient of a note from an adversary who knows the published address and can break the
elliptic-curve part. The drafts do not claim that this holds; they list it as an open issue.
This repository makes no such claim either.

**Limitations at this commit.**

* Only Orchard keys with Ironwood notes are covered. There is no Sapling, no transaction
  format and no batch scanning (see [Status](#status)); the Unified Address is the
  hybrid-only one. Nothing here builds, signs or sends a transaction, and an address made
  here must not be used to receive funds: its typecode is experimental.
* The closure that note decryption hands to Xiphos is **not** constant-time: it uses
  `orchard`'s note parsing, which returns early. The draft requires otherwise
  ([`draft-str4d-full-pq-privacy.md:347-350`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md#L347-L350)).
* The variant with `m` in `C^out` is an experiment of this repository to make finding F-03
  concrete. It is not in the draft, changes a field length of the transaction format and has
  had no security analysis.
* The deferred order of note decryption (`xiphos_zcash::deferred`) is likewise an experiment
  and not in the draft. That it gives the same answers, runs clean under Valgrind up to the
  release of the outcome and costs about as much as a conventional failed trial is measured;
  that it is *safe* is not claimed and has not been analysed (FINDINGS U-12).
* The classical key agreement is recomputed with `pasta_curves`, because `orchard` does not
  export the shared secret as bytes. It is tested against `orchard`, but it is one more piece
  of code that upstream's own tests do not cover.
* The Xiphos code shows no secret-dependent branch or memory access under Valgrind taint
  tracking (`make ct`), on the inputs, compiler, flags and two Kopis backends that were run.
  That is evidence, not a proof, and it says nothing about other compilers or CPUs, or about
  side channels other than branches and addresses.
* `FailureWork::DummyWork` is a cost model for the benchmark. It is not a constant-time
  closure and must not be used as one.
* Timings are single-threaded and, except for one row, one trial at a time, from two recorded
  machines and the development machine; they move by several percent between runs. Which
  conventional trial a hybrid one is compared with changes the ratio a great deal: FINDINGS
  F-05 gives three baselines and says which is which.
* The hybrid trial decryption here does not batch its key agreement across outputs, as a
  wallet would.
* `SecretKey::decap_with_result` takes a closure typed exactly as in the draft and inspects its
  `Result` with an ordinary branch. The draft says that this alone is not sufficient
  ([`draft-str4d-xiphos.md:276-277`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-xiphos.md#L276-L277));
  it exists for tests. `SecretKey::decap` takes a closure that reports success as a
  constant-time flag instead.
* The vectors are produced and checked by the same implementation. They pin its
  behaviour and let another implementation compare; they are not an independent confirmation
  that this implementation reads the draft correctly.
* The assurances of upstream `kopis-rs` (Lean proofs, constant-time checks) are about Kopis as
  shipped upstream. They do not cover the Xiphos composition, and they do not cover the patch
  this repository applies to the vendored crate ([`vendor/README.md`](vendor/README.md)).
* `make kopis-ct` and `make ct` run Valgrind only. Upstream's second phase, a scan of the
  compiled instructions, is skipped for Kopis and has no counterpart for Xiphos here.
* Benchmarks from CI runners are noisy and are an order of magnitude at best.
* The drafts may change. Everything here is tied to the commit named above.
