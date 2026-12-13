# Pinned revisions

Every statement in this repository about "the draft" or "Kopis" refers to exactly these revisions.
If a draft is updated, this file changes first and everything that depends on it is re-checked.

## Specifications

| What | Revision | Notes |
|---|---|---|
| Draft ZIP "Xiphos: Diversifiable Kopis" | `zcash/zips` PR [#1499](https://github.com/zcash/zips/pull/1499), commit `b31d2534e9d2c3deb490affe4e124398962ae8bf`, file [`zips/draft-str4d-xiphos.md`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-xiphos.md) | 511 lines. Status: Draft. |
| Draft ZIP "Full Post-Quantum Privacy" | same PR and commit, file [`zips/draft-str4d-full-pq-privacy.md`](https://github.com/zcash/zips/blob/b31d2534e9d2c3deb490affe4e124398962ae8bf/zips/draft-str4d-full-pq-privacy.md) | 577 lines. Status: Draft. |
| Kopis KEM specification | C2SP [`kopis.md`](https://github.com/C2SP/C2SP/blob/036496465e60816d209d67dbf550e5f3d7c79d81/kopis.md) at commit `036496465e60816d209d67dbf550e5f3d7c79d81`; the drafts cite it as `c2sp.org/kopis@v1.0.0` | Kopis-768: ℓ = 3, t = 4, μ = 8; public key 992 bytes, ciphertext 1088 bytes, secret key 32 bytes. |
| Kopis paper | Basso, Rosenberg, "Kopis: A KEM for Obfuscation", [ePrint 2026/2268](https://eprint.iacr.org/2026/2268), version 1.0 of 2026-09-29 | Source for the security properties claimed for Kopis. |

Line numbers quoted anywhere in this repository (`file.md:NNN`) are line numbers of the files at
the commits above.

## Code and data

| What | Revision | How it is pinned |
|---|---|---|
| `kopis-rs` | `86094b47dbffb57c0d6230fb98897af363dfef57` | Vendored in `vendor/kopis`; `scripts/check-vendor.sh` |
| C2SP/CCTV | `b88c4b206254ac543df240097e0f1fcc6a664821` | Git submodule `third_party/cctv`; the three Kopis vector files are additionally pinned by SHA-256 in `crates/xiphos/tests/kopis_kat.rs` |
| `zcash/orchard` | `02fdc586271ee0f96b2df39d79913d3a38657e68` (crate version `0.17.0-pre.0`) | Cargo git dependency with `rev`, recorded in `Cargo.lock`; built without default features, so without the proving system. The first revision with Ironwood notes (lead byte `0x03`); no released version has them |
| `zcash_note_encryption` | 0.5.1 | `Cargo.lock`. Used for its `Domain` trait, and in tests as the conventional encryption and recovery to compare against |
| Rust toolchain | 1.97.0 | `rust-toolchain.toml` |
| Rust dependencies | — | `Cargo.lock` (and `vendor/kopis/Cargo.lock` for upstream's own tests and harnesses) |

## Planned for later stages (not yet used by any code here)

| What | Revision intended | Why |
|---|---|---|
| Zcash protocol specification | `zcash/zips` commit `22db6bef93e20ac7863da424ae08a020a546978b`, `protocol/protocol.tex` | Security requirements for in-band secret distribution (IND-CCA2 and key privacy) |
