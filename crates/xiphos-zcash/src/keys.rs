//! `ivk^X`, the hybrid incoming viewing key and receiver derivation (F:160-229).

use blake2b_simd::Params;
use ff::PrimeField;
use orchard::keys::{
    Diversifier, DiversifierIndex, FullViewingKey, IncomingViewingKey, PreparedIncomingViewingKey,
    Scope,
};
use pasta_curves::pallas;
use zcash_spec::PrfExpand;
use zeroize::Zeroizing;

use crate::receiver::HybridReceiver;

/// Personalization of the `ivk^X` derivation (F:168, F:176-177).
const XIPHOS_IVK_PERSONALIZATION: &[u8; 16] = b"Zcash_XiphosIVK1";
/// Version byte of the `ivk^X` derivation (F:175-176).
const XIPHOS_IVK_DERIVATION_VERSION: u8 = 0x01;

/// `protocol_id` for Sapling (F:172-173).
pub const PROTOCOL_ID_SAPLING: u8 = 0x01;
/// `protocol_id` for Orchard, "including its use in the Ironwood pool" (F:173-174).
pub const PROTOCOL_ID_ORCHARD: u8 = 0x02;

/// Length of the hybrid Orchard IVK Encoding: the 64-byte Orchard IVK Encoding followed by
/// the 32-byte `ivk^X` (F:202-205).
pub const HYBRID_ORCHARD_IVK_SIZE: usize = 64 + 32;

/// `ivk^X = BLAKE2b-256("Zcash_XiphosIVK1", 0x01 || protocol_id || scope || raw_fvk)`
/// (F:167-178).
///
/// `scope` is `0x00` for the external full viewing key and `0x01` for the internal one, and
/// `raw_fvk` is the raw encoding of *that* key: for the internal scope the caller derives the
/// internal full viewing key first (F:178-179; see [`internal_fvk_bytes`]).
pub fn derive_ivk_x(protocol_id: u8, scope: u8, raw_fvk: &[u8; 96]) -> [u8; 32] {
    let hash = Params::new()
        .hash_length(32)
        .personal(XIPHOS_IVK_PERSONALIZATION)
        .to_state()
        .update(&[XIPHOS_IVK_DERIVATION_VERSION, protocol_id, scope])
        .update(raw_fvk)
        .finalize();
    hash.as_bytes().try_into().expect("32-byte output")
}

/// The raw encoding of the internal full viewing key of `fvk`: `ak || nk || rivk_internal`.
///
/// `orchard` derives `rivk_internal` but does not export it, so it is recomputed here as
/// `ToScalar(PRF^expand_rivk([0x83] || ak || nk))`, the rule `orchard` itself applies. The
/// tests confirm that the key this encoding parses to has, as its *external* incoming viewing
/// key, the *internal* incoming viewing key of `fvk`.
pub fn internal_fvk_bytes(fvk: &FullViewingKey) -> [u8; 96] {
    let mut raw = fvk.to_bytes();
    let ak: [u8; 32] = raw[0..32].try_into().expect("32 bytes");
    let nk: [u8; 32] = raw[32..64].try_into().expect("32 bytes");
    let rivk: [u8; 32] = raw[64..96].try_into().expect("32 bytes");
    let wide = PrfExpand::ORCHARD_RIVK_INTERNAL.with(&rivk, &ak, &nk);
    let rivk_internal = <pallas::Scalar as ff::FromUniformBytes<64>>::from_uniform_bytes(&wide);
    raw[64..96].copy_from_slice(&rivk_internal.to_repr());
    raw
}

/// A paired `(ivk_c, ivk^X)` of one full viewing key and scope (F:333-334), ready for
/// scanning: the classical key is prepared and the Xiphos secret key is expanded.
pub struct HybridIvk {
    pub(crate) ivk_c: IncomingViewingKey,
    pub(crate) prepared_ivk_c: PreparedIncomingViewingKey,
    /// `ivk_c` as the scalar of the key agreement, parsed once so that trial decryption does
    /// not re-validate a secret on every output.
    pub(crate) ivk_c_scalar: pallas::Scalar,
    pub(crate) ivk_x: Zeroizing<[u8; 32]>,
    pub(crate) sk_x: xiphos::SecretKey,
}

impl HybridIvk {
    fn new(ivk_c: IncomingViewingKey, ivk_x: [u8; 32]) -> Self {
        Self {
            prepared_ivk_c: ivk_c.prepare(),
            ivk_c_scalar: crate::kdf::ivk_scalar(&ivk_c.to_bytes())
                .expect("an Orchard incoming viewing key is a non-zero field element"),
            sk_x: xiphos::SecretKey::from_bytes(&ivk_x),
            ivk_c,
            ivk_x: Zeroizing::new(ivk_x),
        }
    }

    /// Derives both keys "from the same full viewing key and scope" (F:203-205, F:222-224).
    pub fn from_fvk(fvk: &FullViewingKey, scope: Scope) -> Self {
        let (scope_byte, raw_fvk) = match scope {
            Scope::External => (0x00, fvk.to_bytes()),
            Scope::Internal => (0x01, internal_fvk_bytes(fvk)),
        };
        Self::new(
            fvk.to_ivk(scope),
            derive_ivk_x(PROTOCOL_ID_ORCHARD, scope_byte, &raw_fvk),
        )
    }

    /// The classical Orchard incoming viewing key `ivk_c`.
    pub fn ivk_c(&self) -> &IncomingViewingKey {
        &self.ivk_c
    }

    /// The Xiphos incoming viewing key `ivk^X`. Secret.
    pub fn ivk_x(&self) -> &[u8; 32] {
        &self.ivk_x
    }

    /// The 96-byte hybrid Orchard IVK Encoding (F:201-205). Secret.
    pub fn to_bytes(&self) -> [u8; HYBRID_ORCHARD_IVK_SIZE] {
        let mut out = [0u8; HYBRID_ORCHARD_IVK_SIZE];
        out[..64].copy_from_slice(&self.ivk_c.to_bytes());
        out[64..].copy_from_slice(&*self.ivk_x);
        out
    }

    /// Parses a hybrid Orchard IVK Encoding. `None` if the Orchard part is invalid.
    ///
    /// Nothing in the encoding lets a reader check that the two halves come from the same
    /// full viewing key.
    pub fn from_bytes(bytes: &[u8; HYBRID_ORCHARD_IVK_SIZE]) -> Option<Self> {
        let ivk_c_bytes: [u8; 64] = bytes[..64].try_into().expect("64 bytes");
        let ivk_c = Option::from(IncomingViewingKey::from_bytes(&ivk_c_bytes))?;
        Some(Self::new(ivk_c, bytes[64..].try_into().expect("32 bytes")))
    }

    /// The hybrid receiver for diversifier `d`: `(d, pk_d)` from the classical key and
    /// `pk^X_d = XiphosSkToPk(ivk^X, d)` (F:189-191, F:207-209).
    pub fn receiver(&self, d: Diversifier) -> HybridReceiver {
        HybridReceiver::from_parts(self.ivk_c.address(d), self.sk_x.public_key(d.as_array()))
    }

    /// The hybrid receiver at diversifier index `j`.
    pub fn receiver_at(&self, j: impl Into<DiversifierIndex>) -> HybridReceiver {
        let address = self.ivk_c.address_at(j);
        let pk_x = self.sk_x.public_key(address.diversifier().as_array());
        HybridReceiver::from_parts(address, pk_x)
    }
}
