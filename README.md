# xiphos-zcash-prototype

[![ci](https://github.com/beriktassuly/xiphos-zcash-prototype/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/beriktassuly/xiphos-zcash-prototype/actions/workflows/ci.yml?query=branch%3Amain)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/beriktassuly/xiphos-zcash-prototype)

**The problem.** Two draft ZIPs, **"Xiphos: Diversifiable Kopis"** and **"Full Post-Quantum
Privacy"** ([zcash/zips PR #1499](https://github.com/zcash/zips/pull/1499), commit
[`b31d2534`](https://github.com/zcash/zips/tree/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips)),
add a post-quantum KEM to Zcash note encryption; they have no reference implementation and
ask for independent test vectors.

**What this is.** An independent Rust implementation written from the draft text, 48 JSON
test vectors, measurements recorded on three machines, and nine findings for the draft's authors.

**Try it** (no node, no funds, no keys; Linux x86-64, or the Codespaces button above):

```sh
git clone --recurse-submodules https://github.com/beriktassuly/xiphos-zcash-prototype
cd xiphos-zcash-prototype
make toolchain     # once: downloads Rust 1.97.0
make demo          # five checked steps; the first build compiles for a minute or two, then it runs in seconds
```

**Three results.**

* **Cost (F-05).** A trial decryption that fails costs, as drafted, 13 times what it costs
  today with the same classical code. Estimated for a day of full blocks and one viewing key,
  on a laptop, one thread: about 80 seconds today, about 17 minutes as drafted.
* **Traffic (F-09).** The compact data a light wallet downloads grows from 148 to 1,236 bytes
  per action, hybrid or not: 1,410 MB a day of full blocks where it is 169 MB today.
* **Recovery (F-03).** As drafted, a sender cannot recover its own hybrid note with the
  outgoing viewing key; 32 more bytes in `C^out`, an experiment, restore that.

**Contribution.** The findings are published as a review on the draft:
[zcash/zips#1499, review 6321722969](https://github.com/zcash/zips/pull/1499#pullrequestreview-6321722969).

**Demo video (2:40):** <https://www.youtube.com/watch?v=AK7MvDI2pRg>

> **Research prototype. No security claim.** The drafts themselves state that Xiphos and the
> hybrid KDF have not been analysed. Nothing here touches a network or real funds, and no key
> in this repository protects anything.

## 1. Team

| Name | Role |
|---|---|
| Mukhammedali Beriktassuly | Solo participant: chose the project and its scope, made the design decisions, reviewed and is responsible for all code, tests, measurements and documents |

| | |
|---|---|
| Project | xiphos-zcash-prototype |
| Event | Zcash Build Weekend Kazakhstan, 19–20 December 2026, online |
| Category | VI. Developer Tools & Infrastructure |
| Licence | MIT OR Apache-2.0 for everything written here; third-party material is listed in [`THIRD-PARTY.md`](THIRD-PARTY.md) |

## 2. Project Description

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
| F-05 | Xiphos adds 29 µs (i5-8300H) and 22 µs (CI) to a failed trial decryption. Doing what the draft requires of a failed trial — the work of a successful one — adds about 800 µs more with the existing code, about 515 µs with one note commitment. Today a failed trial takes 53 to 88 µs, depending on which code computes it; against the same classical code the model is 13 times, or 9 with one commitment. | `measured` |
| F-06 | Under Valgrind taint tracking, this implementation of Xiphos shows no secret-dependent branch or memory access. The note-decryption steps the draft places inside the closure show 36, in the code wallets use today, including Sinsemilla's table lookup. | `measured` |
| F-07 | Sharing the ciphertext hash between viewing keys, which the draft says "remains to be measured", saves 7% of a decapsulation. | `measured` |
| F-08 | A Unified Address holding only a hybrid receiver is 1,700 characters; a conventional Orchard one is 106. | `confirmed` |
| F-09 | The compact data a light wallet downloads grows from 148 to 1,236 bytes per action, for every action of the new bundle variant, hybrid or not. With every block full that is 1,410 MB a day where it is 169 MB today. | `measured` |
| U-12 | **Question to the authors, not a finding.** If the note checks run after Xiphos's validation instead of inside the closure, a failed trial costs the conventional trial plus Xiphos and nothing more (101 µs and 88 µs instead of 919 and 884), and the two cases that must be indistinguishable are: same work, no report under Valgrind, the same time to within measurement noise. Implemented and measured here as an experiment; **not analysed for security**. | `hypothesis` |

### What it means for a wallet

Estimates computed from the recorded measurements and from the consensus limits of ZIP 218,
for a chain whose every block is full: laptop and CI runner, one thread, no batching of the
hybrid trial, not a phone
([`docs/measurements/IMPACT.md`](docs/measurements/IMPACT.md), `make impact`).

* **Traffic.** A light wallet would download 1,410 MB of compact data a day where it downloads
  169 MB today, whether or not anyone pays to a hybrid address (FINDINGS F-09).
* **Scanning.** Trial-decrypting such a day for one viewing key takes about 80 seconds with
  the same classical code (79.7 s on the i5-8300H; 63 s through `orchard`'s batch interface)
  and about 17 minutes as drafted (1,048 s); with the note checks deferred, an experiment that
  is not in the draft, 115 s (FINDINGS F-05, U-12).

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
| **Experiment, not part of the draft:** note checks moved behind Xiphos's validation, with an authenticated decryption that selects instead of branching ([`deferred.rs`](crates/xiphos-zcash/src/deferred.rs)) | **done**: same answers as the drafted order on 200,000 generated outputs, clean under Valgrind up to the release of the outcome, measured; no security analysis (FINDINGS U-12) |
| A day of chain for a scanning wallet: bandwidth and CPU time, computed from the recorded runs and cited consensus limits (`make impact`) | **done**; [`docs/measurements/IMPACT.md`](docs/measurements/IMPACT.md), estimates (FINDINGS F-05, F-09) |
| Demo: five checked steps, no network (`make demo`) | **done** |
| Findings | nine: five confirmed by tests, four measured; and one measured question to the authors (U-12); see [What was found](#what-was-found) |

### Submitted version

| | |
|---|---|
| Repository | <https://github.com/beriktassuly/xiphos-zcash-prototype> |
| Submitted commit | the commit tagged `build-day-2026` |
| Specification followed | `zcash/zips` PR #1499 @ `b31d2534e9d2c3deb490affe4e124398962ae8bf` |

All pinned revisions are listed in [`docs/spec-pin.md`](docs/spec-pin.md).

### Work before the event, what was reused, and AI

**Work before the event.** Everything here, the code, tests, vectors, measurements, documents
and the demo video, was built before the event, from 13 to 18 December 2026, which the event
rules allow; the project is submitted during Build Weekend. The commit history shows what was
done when. Nothing was reused from the author's earlier projects.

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

## 3. Zcash Integration

This project is protocol work on Zcash itself: it implements two draft ZIPs for the Orchard
protocol and reports back to their authors.

**What of Zcash is used.**

| Zcash component | Where it comes from | What it does here |
|---|---|---|
| Orchard keys, addresses and diversifiers; Ironwood notes (lead byte `0x03`), note commitments, nullifiers, value commitments | the [`orchard`](https://github.com/zcash/orchard) crate at a pinned revision | every note, key and commitment in the tests, vectors and benchmarks is a real Orchard-protocol object; hybrid note encryption is built around them |
| Note encryption: `esk` derived from `rseed` (ZIP 212), `ock`, `C^out`, trial decryption, batch trial decryption | [`zcash_note_encryption`](https://crates.io/crates/zcash_note_encryption) 0.5.1 with `orchard`'s Ironwood domain | the conventional scheme the draft extends: reference for the tests and baseline for the measurements |
| Unified Addresses (ZIP 316): F4Jumble, Bech32m, typecode rules | [`zcash_address`](https://crates.io/crates/zcash_address) and `zcash_protocol` | carries the 1,035-byte hybrid receiver; nothing of the container is reimplemented |
| The draft ZIPs "Xiphos: Diversifiable Kopis" and "Full Post-Quantum Privacy" | `zcash/zips` PR #1499 at the pinned commit | implemented from the text: Xiphos-768, `ivk^X`, the hybrid IVK and receiver, `KDF^XOrchard`, hybrid encryption and decryption |
| ZIP 218 consensus limits | `zcash/zips` | the load for the day-of-chain estimates |

**Why there are no transactions and no testnet.** The draft does not assign the bundle
variant identifiers, the branch ID, activation heights or the compact-sync format
([`draft-str4d-full-pq-privacy.md:447-448`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md#L447-L448)),
and the typecodes used here for the hybrid receiver and IVK are experimental. No node on any
network would accept or relay a hybrid output, so the cryptography is exercised directly, on
data shaped as the draft says.

**No real key, nobody's data.** Every key is derived from a fixed public byte pattern or
label, as in `zcash-test-vectors`; the code never contacts a node, a wallet or a server.

**What stays private in a hybrid note, and who can read it.** These properties come from the
Zcash protocol and from the draft, not from this code, and neither the draft nor this
repository claims that the post-quantum part holds: the draft lists its analysis as open.

| Data | Where it is | Who can read it |
|---|---|---|
| Recipient address, value, `rseed` and memo | `C^enc`, encrypted under a key derived from both the elliptic-curve shared secret and the Xiphos shared secret | **the holder of the hybrid incoming viewing key**: both halves are needed, neither opens a note alone (tested). The draft's aim is that someone who knows the address and can break the elliptic-curve part still cannot |
| The same, for the sender looking at its own payment | `C^out`, under the outgoing viewing key | **as drafted, nobody with the outgoing viewing key alone**: it yields `pk_d` and `esk` and the note stays closed (FINDINGS F-03). With `m` added to `C^out`, an experiment that is not in the draft, the key recovers the note |
| `pk_d` and `esk` | `C^out` | the holder of the outgoing viewing key |
| `cmx`, nullifier, `ephemeralKey`, `ct_x`, value commitment | the action, in the clear | everyone; they are meant to reveal nothing about the note |
| That two diversified addresses belong to one key | the two addresses | meant to be nobody without the viewing key. If the same 32-byte secret is also used as a Kopis key, anyone can link them from public values (FINDINGS F-01) |

What depends on this code and not on Zcash: timing. The closure that note decryption hands to
Xiphos is not constant-time here, which the draft requires
([Project Limitations](#7-project-limitations), FINDINGS F-06).

### Who must be trusted

Nothing here should be trusted with funds. For the results to mean what they say, a reader
relies on the following, none of which this repository establishes:

* **The draft's own security analysis, which is open.** The Xiphos draft says the security of
  its composition "has not been established" (`draft-str4d-xiphos.md:107-111`, `289-293`); the
  hybrid KDF "has not received security analysis" (`draft-str4d-full-pq-privacy.md:243`), and
  independent analysis is the first of the draft's open issues (`:511-513`). This repository
  implements and measures; it proves nothing.
* **The hardness assumption under Kopis.** Kopis is built on Module Learning with Rounding
  (Basso and Rosenberg, ePrint 2026/2268), and Xiphos "does not inherit Kopis's IND-CCA
  security claim" (`draft-str4d-xiphos.md:291-292`). What the unlinkability of diversified
  keys reduces to is an open question here (FINDINGS U-06).
* **The Kopis implementation.** Xiphos is built on a vendored copy of `kopis-rs`. Its formal
  verification against the Lean specification is the work of its authors (see "Formal
  verification" in [`vendor/kopis/README.md`](vendor/kopis/README.md)) and was not repeated
  here, neither for the copy patched in this repository
  ([`patches/kopis/0001-hazmat.patch`](patches/kopis/0001-hazmat.patch)) nor for the Xiphos
  code on top of it. `make check` only confirms that the vendored files are the recorded
  ones; `make vendor-check-upstream` that they are upstream plus that patch.
* **Timing.** Xiphos itself shows no secret-dependent branch or memory access under Valgrind
  here, but the closure that note decryption hands to it is not constant-time, which the
  draft requires: 36 sites, in `orchard` and `sinsemilla` (FINDINGS F-06, `make ct`,
  [`docs/measurements/`](docs/measurements/)).
* **This code, which nobody has audited.** One author, no external review of the code. The
  test vectors are generated by the implementation they test; no second implementation of
  Xiphos exists to compare with, so agreement with them shows consistency with this reading
  of the draft, not correctness of the draft or of the reading.

## 4. Installation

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
```

**How long it takes.** `make toolchain` downloads the compiler. The first build then
downloads and compiles the dependencies: for `make demo` about a minute of compiling (60 s
on the 2-vCPU development VM), for `make check` from a clean clone 3 to 5 minutes on the
i5-8300H laptop (3 min 15 s recorded there at an earlier commit). After that nothing is
downloaded again.

## 5. Running the Project

```sh
make demo          # the prototype in five checked steps; see section 8
```

Everything else the project produces is a file that a command regenerates:

```sh
make vectors                 # vectors/ from crates/xiphos-vectors (no change expected)
make impact                  # docs/measurements/IMPACT.md: a day of chain for a wallet
make measurements            # docs/measurements/TABLE.md from the recorded runs
make bench                   # cost of one trial decryption, conventional and hybrid -> artifacts/bench/
make ct                      # Valgrind: Xiphos (must be clean) and note decryption  -> artifacts/ct/
make kopis-ct                # Valgrind: Kopis constant-time baseline -> artifacts/ct/
make kopis-bench             # Kopis-768 benchmark baseline          -> artifacts/bench/
```

To use the code as a library, start from [`crates/xiphos`](crates/xiphos/src/kem.rs) (the KEM)
and [`crates/xiphos-zcash`](crates/xiphos-zcash/src/lib.rs) (keys, receivers, note
encryption); the test vectors and their format are described in
[`vectors/README.md`](vectors/README.md).

## 6. Testing

```sh
make check         # everything a reviewer needs; ends with "=== make check: PASS ==="
```

**How long it takes.** From a clean clone, 3 to 5 minutes on the i5-8300H laptop, most of it
compiling (3 min 15 s recorded there at an earlier commit, before the comparison of the two
decryption orders was added). A repeat run takes about 40 seconds on the development VM;
`make diff-orders` about two minutes there.

What `make check` does:

| Step | What it establishes |
|---|---|
| `scripts/check-vendor.sh` | `vendor/kopis` is exactly the recorded 54 files |
| `sha256sum --check` in `vectors/` | the two vector files are the recorded ones |
| `cargo test --locked --workspace` | Kopis-512/768/1024 reproduce every vector of both vector sets: 8 honest, 6 tampered and 11 malformed vectors per set and parameter set, with the C2SP/CCTV files pinned by SHA-256; Kopis-768 has the key and ciphertext sizes the draft assumes. Xiphos-768: round trips over 64 key/diversifier pairs; the ciphertext equals the Kopis ciphertext for the same inputs while the key differs; 670 single-bit modifications of one ciphertext are all rejected, with an honest closure and with one that accepts anything; a ciphertext is bound to its diversified key. The vector file is byte-for-byte what its generator produces, and each of its 26 vectors behaves as it says through both decapsulation entry points. One 32-byte secret used both as a Kopis key and as a Xiphos key makes its diversified keys linkable from public values (finding F-01). Hybrid notes: `ivk^X` and `KDF^XOrchard` equal the drafted hashes written out independently; the recomputed key agreement and internal full viewing key agree with `orchard`; receivers are 1,035 bytes and parse back; notes round-trip in both scopes; neither half of the key opens a note alone; conventional trial decryption does not recognise a hybrid output; ten kinds of tampering are rejected; a receiver with mismatched halves gives a note that decrypts and is then rejected by Xiphos (F-04). Outgoing recovery: fails as drafted, succeeds given `m`, succeeds with `m` in `C^out` (F-03). The hybrid vector file is what its generator produces and each of its 22 vectors behaves as it says. The failed-trial cost model changes the work and never the answer; the Valgrind log parser reads a sample log correctly. The experimental deferred order gives the same answer as the drafted one on every scenario and note vector, and its selecting AEAD agrees with `chacha20poly1305` on nine lengths and every single-bit change. The hybrid-only Unified Address round-trips through `zcash_address`, has the four recorded lengths, and is rejected where the draft says it must be. The conventional trial decryption written with this repository's classical code, the benchmark's same-code baseline, agrees with `zcash_note_encryption`. The drafted and the deferred order give the same answer on 1,000 generated outputs, covering every place a trial can stop. The compact forms of an action are 148 and 1,236 bytes by serialization. The demo runs and each of its checks holds. `docs/measurements/IMPACT.md` is what its generator prints |
| `cargo test … vendor/kopis … known_answer_tests` | upstream's own known-answer tests pass on the vendored copy |

More:

```sh
make lint                    # rustfmt and clippy
make diff-orders             # drafted order against deferred order on 200,000 generated outputs
make vendor-check-upstream   # network: vendor/kopis equals upstream kopis-rs at the pinned commit
```

The test for finding F-02 alone:

```sh
cargo test --locked -p xiphos-vectors --test hybrid_vectors \
    the_after_note_vector_is_a_well_formed_note_that_xiphos_rejects
```

CI runs `make lint`, `make check`, `make demo`, `make diff-orders`, the vendor comparison, the Valgrind checks and the benchmark on every push and keeps the logs of the constant-time check and the
benchmark as downloadable artifacts
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## 7. Project Limitations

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
* The day-of-chain figures ([`docs/measurements/IMPACT.md`](docs/measurements/IMPACT.md)) are
  estimates: recorded per-trial times multiplied by the largest load the consensus rules
  allow, on a laptop and a CI runner, one thread, with no batching of the hybrid trial. They
  are not measurements of a wallet or of a phone, and no figure for the real load is given.
* That the drafted and the deferred order agree on generated outputs is functional agreement.
  It is not a security argument.

**What's next.**

* The authors' response to the review on the pull request, and a re-check of every finding
  against the next revision of the drafts (FINDINGS U-11).
* A batched hybrid trial decryption, so that the draft rows can be set against today's batch
  row on equal terms (FINDINGS F-05).
* Sapling, which the draft covers and this prototype does not.
* The vectors in the format of `zcash-test-vectors`, if the authors say that is what they
  need.

## 8. Demo

**Video (2:40):** <https://www.youtube.com/watch?v=AK7MvDI2pRg>. It runs the steps below
and shows the measurements and findings; chapters are in the video description.

```sh
make demo
```

No network, no chain, no funds. Each line marked `ok` is a check made while the demo runs;
if one fails it prints `FAIL` and the command exits with an error. Expected output (the
addresses are shortened by the demo; the three timings are a quick estimate that changes
from run to run and are shown here as `NN`; the recorded figures are in
[`docs/measurements/TABLE.md`](docs/measurements/TABLE.md)):

```text
Xiphos and hybrid Orchard note encryption: the prototype in five steps
Draft: zcash/zips pull request #1499 at b31d2534. No network, no chain, no funds.
All keys come from fixed public byte patterns (test accounts 7, 8 and 9).

[1/5] Addresses (ZIP 316 containers from the zcash_address crate)
  hybrid-only Unified Address    u1pxn8aef953y5...awe7kk   1,700 characters
  Orchard-only Unified Address   u1u4zdvtcrjt4c...wfnmrq   106 characters
  ok    the hybrid address decodes back to the same 1,035-byte receiver
  ok    it is more than ten times as long as today's (FINDINGS F-08)

[2/5] Encrypt a note to that address, then scan for it
  Ironwood note of 50,000 zatoshi with a 512-byte memo; the output carries a 1,088-byte ct_x
  ok    the owner's incoming viewing key finds it: value, memo and address match
  ok    another account's key finds nothing

[3/5] The sender looks at its own payment with the outgoing viewing key (F-03)
  ok    as drafted: the key opens C^out and gets pk_d and esk, as it does today
  ok    as drafted: that does not open the note; its key also needs the Xiphos secret
  ok    EXPERIMENT, not in the draft: with m added to C^out (+32 bytes) the key recovers it

[4/5] An output whose decryption succeeds and which Xiphos rejects (F-02)
  the sender flips one bit of ct_x and seals the note under the key that goes with it
  ok    the closure is handed exactly the key the sender used
  ok    under that key the note is authentic and complete
  ok    Xiphos rejects it after the closure succeeded: the wallet sees no payment
  ok    EXPERIMENT, not in the draft: the deferred order rejects it as well

[5/5] What a trial decryption that fails costs (quick estimate, this machine)
  today: a conventional output, this repository's code       NN us
  as drafted, failing closure does the remaining steps       NN us    NN.N x
  EXPERIMENT, not in the draft: note checks deferred         NN us    NN.N x
  (release build, one thread, N/N/N calls; exact numbers: docs/measurements/TABLE.md)
  ok    the drafted failure path did its full work and costs more than today's

All 5 steps passed (12 checks).
```
