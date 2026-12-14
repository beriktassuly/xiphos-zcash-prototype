//! Independent prototype of the draft ZIP "Full Post-Quantum Privacy" for Orchard keys and
//! Ironwood notes.
//!
//! # Status
//!
//! Research code. **No security claim.** The draft states that the hybrid KDF "has not
//! received security analysis" (F:243-244). This crate adds nothing to that.
//!
//! It follows one fixed revision of the draft: `zcash/zips` pull request #1499, commit
//! [`xiphos::SPEC_COMMIT`], file `zips/draft-str4d-full-pq-privacy.md`, cited as `F:NNN`
//! (a line number in that file). `X:NNN` cites `zips/draft-str4d-xiphos.md` the same way.
//!
//! # What is implemented
//!
//! | Draft | Here |
//! |---|---|
//! | Derivation of `ivk^X` (F:162-179) | [`derive_ivk_x`], [`HybridIvk::from_fvk`] |
//! | Hybrid Orchard IVK encoding, 96 bytes (F:201-205) | [`HybridIvk::to_bytes`], [`HybridIvk::from_bytes`] |
//! | Hybrid Orchard receiver, 1,035 bytes (F:197-200, F:207-213) | [`HybridReceiver`], [`HybridIvk::receiver_at`] |
//! | `KDF^XOrchard` (F:277-291) | [`kdf_x_orchard`] |
//! | Hybrid-only Unified Address (F:215), container by `zcash_address` | [`ua::encode_hybrid_only`], [`ua::decode_hybrid_only`] |
//! | Encryption (F:302-323) | [`encrypt_note`], [`encrypt_outgoing`], [`encrypt_outgoing_unrecoverable`] |
//! | Decryption with an incoming viewing key (F:338-371) | [`HybridIvk::try_decrypt`] |
//!
//! Only the Orchard protocol with Ironwood notes (lead byte `0x03`) is covered. Sapling, the
//! transaction format (F:418-443) and batch scanning (F:375-416) are not.
//!
//! # What is not in the draft
//!
//! The draft does not define recovery of a hybrid note with an outgoing viewing key. The
//! module [`ovk`] examines that: what the drafted `C^out` lets its holder do, and a variant
//! that carries the encapsulation randomness `m` in `C^out`. The variant is **this
//! repository's experiment, not part of the draft**.
//!
//! The draft puts every note check inside the closure that Xiphos runs before it validates
//! the ciphertext. The module [`deferred`] is a second experiment: a different order of the
//! same checks, with an authenticated decryption that selects instead of branching. It too is
//! **this repository's experiment, not part of the draft**, and has had no security analysis.
//!
//! The module [`baseline`] is conventional Ironwood decryption written with this crate's own
//! classical code. It is neither an experiment nor part of the draft: it gives the benchmark
//! a baseline computed by the same code as the hybrid rows.
//!
//! # What comes from `orchard` and what does not
//!
//! Keys, addresses, notes, note commitments, note-plaintext parsing, ephemeral-key derivation
//! and `PRF^ock` are those of the `orchard` crate at the pinned revision, reached through its
//! public API. Three things `orchard` does not export are done here and cross-checked against
//! it in the tests:
//!
//! * the shared secret of the key agreement as bytes (needed as a KDF input), computed with
//!   `pasta_curves` from the public encodings of the keys;
//! * the raw encoding of the internal full viewing key (needed for `ivk^X` of the internal
//!   scope);
//! * authenticated encryption with a caller-supplied key, done with the same AEAD crate that
//!   `zcash_note_encryption` uses.
//!
//! # Constant time
//!
//! The draft requires the decryption closure to accumulate failures and avoid
//! secret-dependent early exits (F:347-350). **This crate does not do that**: note parsing
//! and the checks inside the closure go through `orchard` code that returns early. The
//! Xiphos part around the closure does run in full either way.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod baseline;
pub mod deferred;
mod kdf;
mod keys;
mod note_encryption;
pub mod ovk;
mod receiver;
pub mod ua;

pub use kdf::kdf_x_orchard;
pub use keys::{
    HYBRID_ORCHARD_IVK_SIZE, HybridIvk, PROTOCOL_ID_ORCHARD, PROTOCOL_ID_SAPLING, derive_ivk_x,
    internal_fvk_bytes,
};
pub use note_encryption::{
    DecryptedNote, ENC_CIPHERTEXT_SIZE, EncryptError, FailureWork, HybridOutput, MEMO_SIZE,
    NoteCiphertext, OUT_CIPHERTEXT_SIZE, encrypt_note, encrypt_outgoing,
    encrypt_outgoing_unrecoverable, note_plaintext, seal_plaintext_unchecked,
};
pub use receiver::{
    HYBRID_ORCHARD_IVK_TYPECODE, HYBRID_ORCHARD_RECEIVER_SIZE, HYBRID_ORCHARD_RECEIVER_TYPECODE,
    HybridReceiver, ReceiverError,
};

/// The Xiphos-768 sizes the draft's Zcash integration assumes (F:181-185).
pub use xiphos::params::{CT_SIZE as CT_X_SIZE, PK_SIZE as PK_X_SIZE};
