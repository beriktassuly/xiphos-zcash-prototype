//! Test vectors: Xiphos-768 in this module (`vectors/xiphos768.json`) and the hybrid Orchard
//! construction in [`hybrid`] (`vectors/hybrid-orchard.json`).
//!
//! The vectors are a pure function of this file: every input is expanded from a fixed label, so
//! regenerating them always gives the same bytes. `tests/vectors.rs` checks that the committed
//! file equals a fresh regeneration and then runs every vector.
//!
//! # How a decapsulation vector is meant to be used
//!
//! Xiphos decapsulation takes a closure standing for the enclosing decryption (in Zcash: note
//! decryption). A vector therefore has to say how that closure behaves. Every vector uses the
//! same simple model:
//!
//! > the closure succeeds if and only if the key it is given equals `closure.accept_key`, and
//! > on success it returns the diversifier `closure.diversifier`.
//!
//! An implementation under test must (1) call the closure with exactly `provisional_key`, and
//! (2) end in the state named by `expect`. The `kind` of a vector says why:
//!
//! | `kind` | closure | `expect` |
//! |---|---|---|
//! | `accept` | succeeds | `accept` |
//! | `reject-closure-fails` | fails | `reject` |
//! | `reject-after-closure-success` | **succeeds** | `reject` |
//!
//! The last kind is the one that matters most: the enclosing decryption is satisfied, and only
//! the re-encryption check of Xiphos stands between a crafted ciphertext and acceptance. An
//! implementation that accepts whenever the closure succeeds passes every other vector and
//! fails these.

pub mod hybrid;

use serde::{Deserialize, Serialize};
use turboshake::CTurboShake256;
use turboshake::digest::{ExtendableOutput, Update, XofReader};

use kopis::kem_traits::{EncapsulationKey, TryKeyInit};
use kopis::kopis768::Kopis768;
use xiphos::params::{CT_SIZE, DIVERSIFIER_SIZE, PK_SIZE};
use xiphos::{DecryptionError, SecretKey, encap, unchecked};

/// Diversifier length used by the vectors: the one of the draft's Zcash integration.
pub const D: usize = DIVERSIFIER_SIZE;

/// Identifies the vector format.
pub const SCHEMA: &str = "xiphos-vectors/1";

/// The whole vector file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorFile {
    /// Format identifier, [`SCHEMA`].
    pub schema: String,
    /// The specification revision the vectors follow.
    pub spec: String,
    /// Always `"Xiphos-768"`.
    pub parameter_set: String,
    /// Diversifier length in bytes.
    pub diversifier_size: usize,
    /// How the closure of a decapsulation vector behaves.
    pub closure_model: String,
    /// Diversified public-key derivation (`XiphosSkToPk`).
    pub keygen: Vec<KeygenVector>,
    /// Encapsulation (`XiphosEncap`).
    pub encap: Vec<EncapVector>,
    /// Decapsulation (`XiphosDecap`).
    pub decap: Vec<DecapVector>,
}

/// `pk = XiphosSkToPk(sk, d)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenVector {
    /// Unique identifier.
    pub id: String,
    /// What the vector exercises.
    pub description: String,
    /// 32-byte secret key.
    #[serde(with = "hex::serde")]
    pub sk: Vec<u8>,
    /// Diversifier.
    #[serde(with = "hex::serde")]
    pub d: Vec<u8>,
    /// Expected 992-byte public key.
    #[serde(with = "hex::serde")]
    pub pk: Vec<u8>,
}

/// `(k, ct) = XiphosEncap(randomness, pk)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncapVector {
    /// Unique identifier.
    pub id: String,
    /// What the vector exercises.
    pub description: String,
    /// 992-byte public key.
    #[serde(with = "hex::serde")]
    pub pk: Vec<u8>,
    /// 32-byte encapsulation randomness.
    #[serde(with = "hex::serde")]
    pub randomness: Vec<u8>,
    /// Expected 1088-byte ciphertext.
    #[serde(with = "hex::serde")]
    pub ct: Vec<u8>,
    /// Expected 32-byte shared key.
    #[serde(with = "hex::serde")]
    pub k: Vec<u8>,
    /// The shared key plain Kopis returns for the same `(pk, randomness)`. The ciphertext is
    /// the same; this key must differ from `k`.
    #[serde(with = "hex::serde")]
    pub kopis_k: Vec<u8>,
}

/// Behaviour of the closure in a decapsulation vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureModel {
    /// The closure succeeds iff it is called with this key.
    #[serde(with = "hex::serde")]
    pub accept_key: Vec<u8>,
    /// The diversifier the closure returns when it succeeds.
    #[serde(with = "hex::serde")]
    pub diversifier: Vec<u8>,
}

/// One run of `XiphosDecap(sk, ct, closure)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapVector {
    /// Unique identifier.
    pub id: String,
    /// `accept`, `reject-closure-fails` or `reject-after-closure-success`.
    pub kind: String,
    /// What the vector exercises and how the ciphertext was made.
    pub description: String,
    /// 32-byte secret key of the recipient.
    #[serde(with = "hex::serde")]
    pub sk: Vec<u8>,
    /// 1088-byte ciphertext handed to decapsulation.
    #[serde(with = "hex::serde")]
    pub ct: Vec<u8>,
    /// The key decapsulation must pass to the closure.
    #[serde(with = "hex::serde")]
    pub provisional_key: Vec<u8>,
    /// How the closure behaves.
    pub closure: ClosureModel,
    /// `accept` or `reject`.
    pub expect: String,
}

/// `kind` of a vector the closure and decapsulation both accept.
pub const KIND_ACCEPT: &str = "accept";
/// `kind` of a vector the closure itself rejects.
pub const KIND_CLOSURE_FAILS: &str = "reject-closure-fails";
/// `kind` of a vector the closure accepts and decapsulation must still reject.
pub const KIND_AFTER_SUCCESS: &str = "reject-after-closure-success";

/// Expands a label into `N` bytes. All vector inputs come from here.
pub(crate) fn bytes<const N: usize>(label: &str) -> [u8; N] {
    let mut hasher = CTurboShake256::<0x1f>::default();
    hasher.update(b"xiphos-zcash-prototype/vectors/v1/");
    hasher.update(label.as_bytes());
    let mut out = [0u8; N];
    hasher.finalize_xof().read(&mut out);
    out
}

/// The key decapsulation with `sk` hands to the closure for `ct`.
fn provisional_key(sk: &SecretKey, ct: &[u8; CT_SIZE]) -> [u8; 32] {
    let mut seen = [0u8; 32];
    let _ = sk.decap_with_result::<D, ()>(ct, |k| {
        seen = *k;
        Err(DecryptionError)
    });
    seen
}

/// The shared key plain Kopis-768 derives for `(pk, randomness)`.
fn kopis_shared_key(pk: &[u8; PK_SIZE], randomness: &[u8; 32]) -> ([u8; CT_SIZE], [u8; 32]) {
    let ek = <EncapsulationKey<Kopis768> as TryKeyInit>::new_from_slice(pk)
        .expect("every 992-byte string is a Kopis-768 public key");
    let (ct, ss) = ek.encapsulate_deterministic(randomness);
    let mut ct_out = [0u8; CT_SIZE];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; 32];
    ss_out.copy_from_slice(ss.as_slice());
    (ct_out, ss_out)
}

/// Builds the complete vector file.
pub fn generate() -> VectorFile {
    let sk_bytes: [u8; 32] = bytes("sk/0");
    let sk = SecretKey::from_bytes(&sk_bytes);
    let other_sk_bytes: [u8; 32] = bytes("sk/1");
    let other_sk = SecretKey::from_bytes(&other_sk_bytes);

    let d0: [u8; D] = bytes("d/0");
    let d1: [u8; D] = bytes("d/1");
    let d_zero = [0u8; D];
    let d_ones = [0xffu8; D];

    // --- key derivation ---------------------------------------------------------------------
    let mut keygen = Vec::new();
    let keygen_cases: [(&str, &str, [u8; 32], [u8; D]); 6] = [
        (
            "keygen-0",
            "random secret key, random diversifier",
            sk_bytes,
            d0,
        ),
        (
            "keygen-1",
            "same secret key, second diversifier",
            sk_bytes,
            d1,
        ),
        (
            "keygen-2",
            "same secret key, all-zero diversifier",
            sk_bytes,
            d_zero,
        ),
        (
            "keygen-3",
            "same secret key, all-0xff diversifier",
            sk_bytes,
            d_ones,
        ),
        (
            "keygen-4",
            "second secret key, first diversifier",
            other_sk_bytes,
            d0,
        ),
        (
            "keygen-5",
            "all-zero secret key, all-zero diversifier",
            [0u8; 32],
            d_zero,
        ),
    ];
    for (id, description, skb, d) in keygen_cases {
        keygen.push(KeygenVector {
            id: id.into(),
            description: description.into(),
            sk: skb.to_vec(),
            d: d.to_vec(),
            pk: SecretKey::from_bytes(&skb).public_key(&d).to_vec(),
        });
    }

    // --- encapsulation ----------------------------------------------------------------------
    let pk0 = sk.public_key(&d0);
    let pk1 = sk.public_key(&d1);
    let pk_zero = sk.public_key(&d_zero);
    let pk_ones = sk.public_key(&d_ones);
    let other_pk0 = other_sk.public_key(&d0);

    let mut encap_vectors = Vec::new();
    let encap_cases: [(&str, &str, [u8; PK_SIZE], [u8; 32]); 4] = [
        ("encap-0", "to keygen-0", pk0, bytes("m/0")),
        ("encap-1", "to keygen-1", pk1, bytes("m/1")),
        (
            "encap-2",
            "to keygen-2 with all-zero randomness",
            pk_zero,
            [0u8; 32],
        ),
        (
            "encap-3",
            "to a public key that is 992 bytes of 0xff (every 992-byte string is accepted)",
            [0xffu8; PK_SIZE],
            bytes("m/3"),
        ),
    ];
    for (id, description, pk, m) in encap_cases {
        let (k, ct) = encap(&m, &pk);
        let (kopis_ct, kopis_k) = kopis_shared_key(&pk, &m);
        assert_eq!(
            ct, kopis_ct,
            "{id}: Xiphos and Kopis ciphertexts must coincide (X:385)"
        );
        assert_ne!(k, kopis_k, "{id}: Xiphos and Kopis keys must differ");
        encap_vectors.push(EncapVector {
            id: id.into(),
            description: description.into(),
            pk: pk.to_vec(),
            randomness: m.to_vec(),
            ct: ct.to_vec(),
            k: k.to_vec(),
            kopis_k: kopis_k.to_vec(),
        });
    }

    // --- decapsulation ----------------------------------------------------------------------
    let mut decap = Vec::new();
    let mut push = |id: &str,
                    kind: &str,
                    description: &str,
                    skb: [u8; 32],
                    ct: [u8; CT_SIZE],
                    accept_key: [u8; 32],
                    diversifier: [u8; D]| {
        let pk = provisional_key(&SecretKey::from_bytes(&skb), &ct);
        match kind {
            KIND_CLOSURE_FAILS => assert_ne!(pk, accept_key, "{id}: closure must fail"),
            _ => assert_eq!(pk, accept_key, "{id}: closure must succeed"),
        }
        decap.push(DecapVector {
            id: id.into(),
            kind: kind.into(),
            description: description.into(),
            sk: skb.to_vec(),
            ct: ct.to_vec(),
            provisional_key: pk.to_vec(),
            closure: ClosureModel {
                accept_key: accept_key.to_vec(),
                diversifier: diversifier.to_vec(),
            },
            expect: if kind == KIND_ACCEPT {
                "accept"
            } else {
                "reject"
            }
            .into(),
        });
    };

    // Honest encapsulations.
    let m0: [u8; 32] = bytes("m/0");
    let (k0, ct0) = encap(&m0, &pk0);
    push(
        "decap-accept-0",
        KIND_ACCEPT,
        "honest encapsulation to the key for a random diversifier",
        sk_bytes,
        ct0,
        k0,
        d0,
    );
    let (k, ct) = encap(&bytes("m/zero-d"), &pk_zero);
    push(
        "decap-accept-1",
        KIND_ACCEPT,
        "honest encapsulation to the key for the all-zero diversifier (the diversifier value \
         the fallback path also uses, here with the real matrix seed)",
        sk_bytes,
        ct,
        k,
        d_zero,
    );
    let (k, ct) = encap(&bytes("m/ones-d"), &pk_ones);
    push(
        "decap-accept-2",
        KIND_ACCEPT,
        "honest encapsulation to the key for the all-0xff diversifier",
        sk_bytes,
        ct,
        k,
        d_ones,
    );
    let (k, ct) = encap(&[0u8; 32], &pk1);
    push(
        "decap-accept-3",
        KIND_ACCEPT,
        "honest encapsulation with all-zero randomness",
        sk_bytes,
        ct,
        k,
        d1,
    );

    // The enclosing decryption fails.
    push(
        "decap-closure-fails-0",
        KIND_CLOSURE_FAILS,
        "decap-accept-0 with the closure expecting a different key: a valid Xiphos ciphertext \
         whose enclosing decryption fails",
        sk_bytes,
        ct0,
        bytes("k/unrelated"),
        d0,
    );
    let mut ct = ct0;
    ct[0] ^= 0x80;
    push(
        "decap-closure-fails-1",
        KIND_CLOSURE_FAILS,
        "decap-accept-0 with the top bit of the first ciphertext byte flipped; the closure \
         expects the sender's key",
        sk_bytes,
        ct,
        k0,
        d0,
    );
    let mut ct = ct0;
    ct[CT_SIZE - 1] ^= 0x80;
    push(
        "decap-closure-fails-2",
        KIND_CLOSURE_FAILS,
        "decap-accept-0 with the top bit of the last ciphertext byte flipped; the closure \
         expects the sender's key",
        sk_bytes,
        ct,
        k0,
        d0,
    );
    let (k, ct) = encap(&m0, &other_pk0);
    push(
        "decap-closure-fails-3",
        KIND_CLOSURE_FAILS,
        "honest encapsulation to another recipient's key for the same diversifier; the \
         closure expects the sender's key",
        sk_bytes,
        ct,
        k,
        d0,
    );
    let (kopis_ct, kopis_k) = kopis_shared_key(&pk0, &m0);
    push(
        "decap-closure-fails-4",
        KIND_CLOSURE_FAILS,
        "the sender used plain Kopis encapsulation: the ciphertext is that of decap-accept-0, \
         but the closure expects the Kopis shared key",
        sk_bytes,
        kopis_ct,
        kopis_k,
        d0,
    );
    push(
        "decap-closure-fails-5",
        KIND_CLOSURE_FAILS,
        "ciphertext of 1088 zero bytes; the closure expects an unrelated key",
        sk_bytes,
        [0u8; CT_SIZE],
        bytes("k/unrelated"),
        d0,
    );

    // The enclosing decryption succeeds, and decapsulation must still reject. In each case the
    // sender knows the message the ciphertext decrypts to, derives the provisional key from it
    // exactly as the recipient will (X:199-200), and uses that key for the enclosing encryption.
    let m: [u8; 32] = bytes("m/after-success-0");
    let ct = unchecked::pke_encrypt(&bytes("r/not-from-fo"), &pk0, &m);
    push(
        "decap-after-success-0",
        KIND_AFTER_SUCCESS,
        "PKE encryption of a message to the right key, but with encryption randomness that is \
         not derived from the message and the public key; the closure accepts the key derived \
         from that message and this ciphertext",
        sk_bytes,
        ct,
        unchecked::shared_key(&m, &ct),
        d0,
    );

    let mut ct = ct0;
    ct[0] ^= 0x01;
    push(
        "decap-after-success-1",
        KIND_AFTER_SUCCESS,
        "decap-accept-0 with bit 0 of the first ciphertext byte flipped, which here does not \
         change the message it decrypts to; the closure accepts the key derived from that \
         message and the modified ciphertext",
        sk_bytes,
        ct,
        unchecked::shared_key(&m0, &ct),
        d0,
    );

    let mut ct = ct0;
    ct[CT_SIZE - 1] ^= 0x10;
    push(
        "decap-after-success-2",
        KIND_AFTER_SUCCESS,
        "decap-accept-0 with bit 4 of the last ciphertext byte flipped, which here does not \
         change the message it decrypts to; the closure accepts the key derived from that \
         message and the modified ciphertext",
        sk_bytes,
        ct,
        unchecked::shared_key(&m0, &ct),
        d0,
    );

    push(
        "decap-after-success-3",
        KIND_AFTER_SUCCESS,
        "decap-accept-0 unchanged, but the closure reports a different diversifier of the \
         same recipient: the ciphertext is valid for one of the recipient's keys and not for \
         the one the enclosing decryption names",
        sk_bytes,
        ct0,
        k0,
        d1,
    );

    push(
        "decap-after-success-4",
        KIND_AFTER_SUCCESS,
        "decap-accept-0 unchanged, but the closure reports the all-zero diversifier",
        sk_bytes,
        ct0,
        k0,
        d_zero,
    );

    let m: [u8; 32] = bytes("m/after-success-5");
    let (_, ct) = encap(&m, &other_pk0);
    let leaked = provisional_key(&sk, &ct);
    push(
        "decap-after-success-5",
        KIND_AFTER_SUCCESS,
        "honest encapsulation to another recipient's key; the closure accepts whatever key \
         this recipient derives from it (a model of an enclosing decryption that does not \
         authenticate anything)",
        sk_bytes,
        ct,
        leaked,
        d0,
    );

    VectorFile {
        schema: SCHEMA.into(),
        spec: format!(
            "zcash/zips pull request #1499 @ {}, zips/draft-str4d-xiphos.md",
            xiphos::SPEC_COMMIT
        ),
        parameter_set: "Xiphos-768".into(),
        diversifier_size: D,
        closure_model: "The closure succeeds if and only if the key it is called with equals \
                        closure.accept_key; on success it returns closure.diversifier. \
                        Decapsulation must call the closure with exactly provisional_key."
            .into(),
        keygen,
        encap: encap_vectors,
        decap,
    }
}

/// The exact bytes of a vector file: pretty-printed JSON and a final newline.
pub fn render<T: Serialize>(file: &T) -> String {
    let mut out = serde_json::to_string_pretty(file).expect("vectors serialize");
    out.push('\n');
    out
}
