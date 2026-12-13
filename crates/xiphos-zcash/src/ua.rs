//! A Unified Address that carries a hybrid Orchard receiver (F:194-220).
//!
//! The ZIP 316 container — item ordering, padding, F4Jumble, Bech32m, the human-readable
//! prefixes — is entirely the `zcash_address` crate's. That crate does not know the hybrid
//! receiver: its typecode, `0xFFFB`, is one of those ZIP 316 reserves for experiments, and
//! the crate carries such an item as an unknown receiver with opaque bytes. This module puts
//! the 1,035-byte Receiver Encoding into that item and takes it out again.
//!
//! Only the "hybrid-only" address of the draft is built here: "A hybrid-only UA contains
//! exactly one hybrid Receiver" (F:215). The typecodes are experimental and "none is
//! permanently allocated" (F:220); an address made here is for measuring and testing, not for
//! receiving funds.

use zcash_address::unified::{self, Container, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

use crate::receiver::{HYBRID_ORCHARD_RECEIVER_TYPECODE, HybridReceiver, ReceiverError};

/// Why a string was not accepted as a hybrid-only Unified Address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UaError {
    /// `zcash_address` rejected the string or the items.
    Container(String),
    /// The address does not consist of exactly one hybrid Orchard receiver.
    NotHybridOnly,
    /// The hybrid receiver item is malformed (F:211-213).
    Receiver(ReceiverError),
}

/// The Unified Address consisting of `receiver` alone, for `network`.
///
/// Encoded as a ZIP 316 Revision 0 address (prefix `u` on Mainnet, `utest` on Testnet).
pub fn encode_hybrid_only(
    receiver: &HybridReceiver,
    network: NetworkType,
) -> Result<String, UaError> {
    let item = Uitem::Data(Receiver::Unknown {
        typecode: HYBRID_ORCHARD_RECEIVER_TYPECODE,
        data: receiver.to_bytes().to_vec(),
    });
    let address = unified::Address::try_from_items(Revision::R0, vec![item])
        .map_err(|e| UaError::Container(e.to_string()))?;
    Ok(address.encode(&network))
}

/// Parses a hybrid-only Unified Address.
///
/// Rejects what the draft says a consumer must reject (F:211-213): a hybrid receiver whose
/// encoding is not 1,035 bytes or whose payment address is invalid. Rejects anything that is
/// not a hybrid-only address, because this prototype implements nothing else.
pub fn decode_hybrid_only(s: &str) -> Result<(NetworkType, HybridReceiver), UaError> {
    let (network, _revision, address) =
        unified::Address::decode(s).map_err(|e| UaError::Container(e.to_string()))?;
    match address.items_as_parsed() {
        [Uitem::Data(Receiver::Unknown { typecode, data })]
            if *typecode == HYBRID_ORCHARD_RECEIVER_TYPECODE =>
        {
            HybridReceiver::from_bytes(data)
                .map(|receiver| (network, receiver))
                .map_err(UaError::Receiver)
        }
        _ => Err(UaError::NotHybridOnly),
    }
}
