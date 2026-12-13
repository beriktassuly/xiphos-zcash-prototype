//! The hybrid Orchard receiver (F:194-216).

use orchard::Address;
use xiphos::params::PK_SIZE;

/// Experimental ZIP 316 typecode of the hybrid Orchard receiver (F:197-198, F:220).
pub const HYBRID_ORCHARD_RECEIVER_TYPECODE: u32 = 0xFFFB;
/// Experimental ZIP 316 typecode of the hybrid Orchard IVK (F:201-202, F:220).
pub const HYBRID_ORCHARD_IVK_TYPECODE: u32 = 0xFFFD;

/// Length of a hybrid receiver encoding: 43 bytes of raw payment address and 992 bytes of
/// Xiphos public key (F:198-200).
pub const HYBRID_ORCHARD_RECEIVER_SIZE: usize = 43 + PK_SIZE;

const _: () = assert!(HYBRID_ORCHARD_RECEIVER_SIZE == 1035);

/// Why a receiver encoding was rejected (F:211-213).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverError {
    /// The encoding is not 1,035 bytes long.
    Length,
    /// The first 43 bytes are not a valid Orchard payment address.
    Address,
}

/// A hybrid Orchard receiver: an Orchard payment address `(d, pk_d)` and the Xiphos public
/// key `pk^X_d` for the same diversifier.
///
/// Nothing in a receiver lets its reader check that the two halves belong together: "a sender
/// can check the length and encoding of a supplied Xiphos public key, but cannot establish its
/// relationship to `d` without the recipient's secret key" (F:456-458).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridReceiver {
    address: Address,
    pk_x: [u8; PK_SIZE],
}

impl HybridReceiver {
    /// Puts the two halves together without checking that they belong together.
    pub fn from_parts(address: Address, pk_x: [u8; PK_SIZE]) -> Self {
        Self { address, pk_x }
    }

    /// The Orchard payment address `(d, pk_d)`.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The Xiphos public key `pk^X_d`.
    pub fn pk_x(&self) -> &[u8; PK_SIZE] {
        &self.pk_x
    }

    /// The 1,035-byte Receiver Encoding (F:198-200).
    pub fn to_bytes(&self) -> [u8; HYBRID_ORCHARD_RECEIVER_SIZE] {
        let mut out = [0u8; HYBRID_ORCHARD_RECEIVER_SIZE];
        out[..43].copy_from_slice(&self.address.to_raw_address_bytes());
        out[43..].copy_from_slice(&self.pk_x);
        out
    }

    /// Parses a Receiver Encoding, rejecting what F:211-213 says must be rejected.
    ///
    /// The draft also requires rejecting an invalid `pk^X_d` encoding. For Xiphos-768 there
    /// is none to reject: a public key is 960 bytes of packed 10-bit coefficients, every
    /// value of which is in range, followed by a 32-byte seed, so all 992-byte strings parse.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ReceiverError> {
        let bytes: &[u8; HYBRID_ORCHARD_RECEIVER_SIZE] =
            bytes.try_into().map_err(|_| ReceiverError::Length)?;
        let raw_address: [u8; 43] = bytes[..43].try_into().expect("43 bytes");
        let address = Option::from(Address::from_raw_address_bytes(&raw_address))
            .ok_or(ReceiverError::Address)?;
        let pk_x: [u8; PK_SIZE] = bytes[43..].try_into().expect("992 bytes");
        Ok(Self { address, pk_x })
    }
}
