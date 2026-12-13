//! Independent prototype of the draft ZIP "Xiphos: Diversifiable Kopis".
//!
//! # Status
//!
//! Research code. **No security claim.** The draft itself says that Xiphos has no security
//! analysis yet and does not inherit the IND-CCA claim of Kopis.
//!
//! This crate is written against one fixed revision of the draft:
//!
//! * `zcash/zips` pull request #1499, commit [`SPEC_COMMIT`],
//!   file `zips/draft-str4d-xiphos.md` (cited below as `X:NNN`, a line number in that file).
//!
//! # What is implemented
//!
//! Xiphos-768, i.e. Xiphos over the Kopis-768 parameter set, for any diversifier length:
//!
//! | Draft | Here |
//! |---|---|
//! | `XiphosExpandSecretKey` (X:161-167) | [`SecretKey::from_bytes`] |
//! | `XiphosDerivePublicKey`, `XiphosSkToPk` (X:169-184) | [`SecretKey::public_key`] |
//! | `XiphosEncap` (X:194-201) | [`encap`] |
//! | `XiphosPkeDecrypt`, `XiphosDecap` (X:221-262) | [`SecretKey::decap`], [`SecretKey::decap_with_result`] |
//!
//! The batch scheduling of X:295-336 is not implemented; the draft defines it as equivalent to
//! running the scalar operation once per trial.
//!
//! # What the vendored Kopis crate does and does not give us
//!
//! The polynomial arithmetic, sampling, encodings and PKE encryption come from the vendored
//! `kopis` crate through its `hazmat` module, which this repository adds as a patch
//! (`patches/kopis/0001-hazmat.patch`). Upstream `kopis` is formally verified against the C2SP
//! Lean specification and has a constant-time harness. Both statements are about **Kopis as
//! upstream ships it**. They say nothing about the composition in this crate: diversified
//! keys, the alternate key derivation and the deferred re-encryption check are outside the
//! scope of upstream's proofs and checks.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod kem;

pub use kem::{ClosureOutput, DecapsulationError, DecryptionError, SecretKey, encap, unchecked};

/// The `zcash/zips` commit this prototype follows (head of pull request #1499).
pub const SPEC_COMMIT: &str = "b31d2534e9d2c3deb490affe4e124398962ae8bf";

/// Parameters of Xiphos-768 as selected by the draft's Zcash integration.
///
/// Line numbers refer to the files at [`SPEC_COMMIT`](crate::SPEC_COMMIT).
pub mod params {
    /// Size in bytes of a Xiphos secret key (the Kopis seed).
    ///
    /// `draft-str4d-full-pq-privacy.md`, line 183.
    pub const SK_SIZE: usize = 32;

    /// Size in bytes of a diversified Xiphos-768 public key.
    ///
    /// `draft-str4d-full-pq-privacy.md`, line 184. Equal to the Kopis-768 public key size.
    pub const PK_SIZE: usize = 992;

    /// Size in bytes of a Xiphos-768 ciphertext.
    ///
    /// `draft-str4d-full-pq-privacy.md`, line 184. Equal to the Kopis-768 ciphertext size.
    pub const CT_SIZE: usize = 1088;

    /// Size in bytes of a diversifier in the Zcash integration (the raw Sapling/Orchard `d`).
    ///
    /// `draft-str4d-full-pq-privacy.md`, line 183.
    pub const DIVERSIFIER_SIZE: usize = 11;

    /// Size in bytes of the shared secret handed to the enclosing decryption.
    pub const SHARED_SECRET_SIZE: usize = 32;

    /// TurboSHAKE256 domain separator: diversified matrix-seed derivation.
    ///
    /// `draft-str4d-xiphos.md`, line 140.
    pub const DOMSEP_DIVERSIFY: u8 = 0x51;

    /// TurboSHAKE256 domain separator: ciphertext hash.
    ///
    /// `draft-str4d-xiphos.md`, line 141.
    pub const DOMSEP_CTHASH: u8 = 0x52;

    /// TurboSHAKE256 domain separator: provisional shared-secret derivation.
    ///
    /// `draft-str4d-xiphos.md`, line 142.
    pub const DOMSEP_SHAREDSECRET: u8 = 0x53;

    /// TurboSHAKE256 domain separator: fallback matrix-seed derivation.
    ///
    /// `draft-str4d-xiphos.md`, line 143.
    pub const DOMSEP_FALLBACK: u8 = 0x54;

    /// Kopis domain separator for secret-key expansion (C2SP `kopis.md`), which the draft
    /// reuses unchanged (`draft-str4d-xiphos.md`, line 162).
    pub const DOMSEP_KGEXPAND: u8 = 0x01;

    /// Kopis domain separator for the Fujisaki-Okamoto hash (C2SP `kopis.md`), which the draft
    /// reuses unchanged (`draft-str4d-xiphos.md`, line 196).
    pub const DOMSEP_FO: u8 = 0x05;
}

#[cfg(test)]
mod tests {
    use super::params::*;

    /// The four Xiphos separators must be distinct from each other and from the six separators
    /// Kopis already uses (0x01..=0x06, C2SP `kopis.md`), and must be valid TurboSHAKE
    /// separators (0x01..=0x7f, RFC 9861).
    #[test]
    fn domain_separators_are_disjoint_and_valid() {
        let xiphos = [
            DOMSEP_DIVERSIFY,
            DOMSEP_CTHASH,
            DOMSEP_SHAREDSECRET,
            DOMSEP_FALLBACK,
        ];
        let kopis = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06];

        for (i, a) in xiphos.iter().enumerate() {
            assert!((0x01..=0x7f).contains(a));
            assert!(!kopis.contains(a));
            for b in &xiphos[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
