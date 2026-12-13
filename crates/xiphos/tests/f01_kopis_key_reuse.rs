//! FINDINGS.md, finding F-01: the secret-key expansion of Xiphos is the secret-key expansion of
//! Kopis.
//!
//! `XiphosExpandSecretKey` (X:161-167) hashes `sk || ℓ` under `DOMSEP_KGEXPAND` and splits the
//! output into `(mat_seed, secret_seed, z)`. `ExpandSecretKey` of the Kopis specification does
//! exactly the same. The two schemes then treat `mat_seed` differently:
//!
//! * Kopis publishes it: a Kopis public key is `serialize_vec(10, b) || mat_seed`.
//! * Xiphos keeps it and derives the public seed of each diversified key from it:
//!   `rho_d = TurboSHAKE256(mat_seed || d, 32, DOMSEP_DIVERSIFY)` (X:174).
//!
//! So if one 32-byte secret is ever used both as a Kopis key and as a Xiphos key, the Kopis
//! public key hands out `mat_seed`, and anyone can recompute `rho_d` for a known diversifier and
//! compare it with the last 32 bytes of a diversified public key. The test below does that
//! using public values only.
//!
//! The Zcash integration in the companion draft derives a dedicated Xiphos key and does not
//! use it with plain Kopis, so it is not affected as drafted. The draft does not state the
//! requirement, though.

use kopis::kem_traits::{DecapsulationKey, Decapsulator, KeyExport, KeyInit};
use kopis::kopis768::Kopis768;
use turboshake::CTurboShake256;
use turboshake::digest::{ExtendableOutput, Update, XofReader};
use xiphos::SecretKey;
use xiphos::params::{DIVERSIFIER_SIZE, DOMSEP_DIVERSIFY, PK_SIZE};

const D: usize = DIVERSIFIER_SIZE;

/// What an observer computes from public data: the matrix seed a diversified key *would* have
/// if it belonged to the owner of `mat_seed`.
fn rho_from_public_values(mat_seed: &[u8], d: &[u8; D]) -> [u8; 32] {
    let mut hasher = CTurboShake256::<DOMSEP_DIVERSIFY>::default();
    hasher.update(mat_seed);
    hasher.update(d);
    let mut rho = [0u8; 32];
    hasher.finalize_xof().read(&mut rho);
    rho
}

/// Whether the diversified public key `(d, pk)` belongs to the owner of the Kopis public key.
fn links(kopis_pk: &[u8], d: &[u8; D], pk: &[u8; PK_SIZE]) -> bool {
    let mat_seed = &kopis_pk[PK_SIZE - 32..];
    rho_from_public_values(mat_seed, d) == pk[PK_SIZE - 32..]
}

#[test]
fn a_kopis_public_key_links_the_xiphos_keys_of_the_same_secret() {
    let shared_secret = [0x42u8; 32];
    let unrelated_secret = [0x43u8; 32];

    // The same 32 bytes, used as a Kopis-768 key. Its public key is public.
    let kopis_sk =
        <DecapsulationKey<Kopis768> as KeyInit>::new_from_slice(&shared_secret).expect("32 bytes");
    let kopis_pk = kopis_sk.encapsulation_key().to_bytes();
    assert_eq!(kopis_pk.len(), PK_SIZE);

    // Diversified Xiphos keys of that secret and of an unrelated one. Also public.
    let ours = SecretKey::from_bytes(&shared_secret);
    let theirs = SecretKey::from_bytes(&unrelated_secret);
    let diversifiers: [[u8; D]; 3] = [[0u8; D], [1u8; D], [0xa5u8; D]];

    for d in &diversifiers {
        assert!(
            links(&kopis_pk, d, &ours.public_key(d)),
            "the observer recognises every diversified key of the shared secret"
        );
        assert!(
            !links(&kopis_pk, d, &theirs.public_key(d)),
            "and does not confuse it with a key of someone else"
        );
    }

    // Without the Kopis public key the diversified keys share no bytes that would link them:
    // both halves differ between any two of them.
    let a = ours.public_key(&diversifiers[0]);
    let b = ours.public_key(&diversifiers[1]);
    assert_ne!(a[PK_SIZE - 32..], b[PK_SIZE - 32..]);
    assert_ne!(a[..PK_SIZE - 32], b[..PK_SIZE - 32]);
}
