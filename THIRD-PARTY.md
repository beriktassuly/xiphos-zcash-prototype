# Third-party material

Everything written for this repository is licensed MIT OR Apache-2.0 (`LICENSE-MIT`,
`LICENSE-APACHE`). The material below belongs to others and keeps its own terms.

| Material | Where | Revision | Licence | How it is used |
|---|---|---|---|---|
| `kopis-rs` (Michael Rosenberg) | `vendor/kopis/` | `86094b47dbffb57c0d6230fb98897af363dfef57` | MIT OR Apache-2.0; see the three licence files in that directory | Vendored subset with one additive patch (`patches/kopis/0001-hazmat.patch`, same licence). Details in `vendor/README.md`. |
| C2SP/CCTV Kopis test vectors | `third_party/cctv/` (git submodule) | `b88c4b206254ac543df240097e0f1fcc6a664821` | No licence file in that repository | Read by tests, unmodified. Not copied into this repository and not redistributed by it. |
| `orchard` (Electric Coin Company and contributors) | Cargo git dependency, not copied | `02fdc586271ee0f96b2df39d79913d3a38657e68` (crate version 0.17.0-pre.0) | MIT OR Apache-2.0 | Orchard keys, addresses, Ironwood notes, commitments and note-plaintext parsing, through its public API, without its proving system. |
| `zcash_address` (Electric Coin Company and contributors) | Cargo dependency, not copied | 0.14.1 | MIT OR Apache-2.0 | The ZIP 316 Unified Address container (F4Jumble, Bech32m, item rules) around the hybrid receiver. |
| Draft ZIPs "Xiphos: Diversifiable Kopis" and "Full Post-Quantum Privacy" (Jack Grigg; credits: Daira-Emma Hopwood) | not included; cited by file and line | `zcash/zips` pull request #1499, commit `b31d2534e9d2c3deb490affe4e124398962ae8bf` | MIT, as stated in each draft's header | The specification this prototype follows. Constants are transcribed with line references. |
| C2SP Kopis specification | not included; cited | `kopis.md` at C2SP commit `036496465e60816d209d67dbf550e5f3d7c79d81` (Kopis v1.0.0) | see C2SP | Reference for the underlying KEM. |
| Constant-time harness `crates/xiphos-ct` and `scripts/ct-xiphos.sh` | this repository | method, the shape of `shim.c` and of the negative control, and the choice of compiler flags follow `vendor/kopis/ct-check/` and `vendor/kopis/ct-check.sh` | MIT OR Apache-2.0 (upstream `kopis-rs`) | Valgrind taint tracking for Xiphos and for note decryption. |
| Per-vector checks in `crates/xiphos/tests/kopis_kat.rs` | this repository | adapted from `vendor/kopis/tests/known_answer_tests.rs` | MIT OR Apache-2.0 (upstream `kopis-rs`) | Test harness logic. |

Rust dependencies are pinned in `Cargo.lock`; their licences are those declared by each crate.
