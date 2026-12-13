# Third-party material

Everything written for this repository is licensed MIT OR Apache-2.0 (`LICENSE-MIT`,
`LICENSE-APACHE`). The material below belongs to others and keeps its own terms.

| Material | Where | Revision | Licence | How it is used |
|---|---|---|---|---|
| `kopis-rs` (Michael Rosenberg) | `vendor/kopis/` | `86094b47dbffb57c0d6230fb98897af363dfef57` | MIT OR Apache-2.0; see the three licence files in that directory | Vendored subset with one additive patch (`patches/kopis/0001-hazmat.patch`, same licence). Details in `vendor/README.md`. |
| C2SP/CCTV Kopis test vectors | `third_party/cctv/` (git submodule) | `b88c4b206254ac543df240097e0f1fcc6a664821` | No licence file in that repository | Read by tests, unmodified. Not copied into this repository and not redistributed by it. |
| Draft ZIPs "Xiphos: Diversifiable Kopis" and "Full Post-Quantum Privacy" (Jack Grigg; credits: Daira-Emma Hopwood) | not included; cited by file and line | `zcash/zips` pull request #1499, commit `b31d2534e9d2c3deb490affe4e124398962ae8bf` | MIT, as stated in each draft's header | The specification this prototype follows. Constants are transcribed with line references. |
| C2SP Kopis specification | not included; cited | `kopis.md` at C2SP commit `036496465e60816d209d67dbf550e5f3d7c79d81` (Kopis v1.0.0) | see C2SP | Reference for the underlying KEM. |
| Per-vector checks in `crates/xiphos/tests/kopis_kat.rs` | this repository | adapted from `vendor/kopis/tests/known_answer_tests.rs` | MIT OR Apache-2.0 (upstream `kopis-rs`) | Test harness logic. |

Rust dependencies are pinned in `Cargo.lock`; their licences are those declared by each crate.
