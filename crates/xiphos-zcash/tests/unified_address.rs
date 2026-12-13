//! The Unified Address that carries a hybrid receiver (F:194-220), through `zcash_address`.

mod common;

use common::fvk;
use orchard::keys::Scope;
use xiphos_zcash::{
    HYBRID_ORCHARD_RECEIVER_TYPECODE, HybridIvk, ReceiverError,
    ua::{UaError, decode_hybrid_only, encode_hybrid_only},
};
use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding, Receiver, Revision, Uitem},
};
use zcash_protocol::consensus::NetworkType;

/// A Unified Address of arbitrary items, straight from `zcash_address`.
fn ua(items: Vec<Receiver>, network: NetworkType) -> String {
    unified::Address::try_from_items(Revision::R0, items.into_iter().map(Uitem::Data).collect())
        .expect("valid items")
        .encode(&network)
}

#[test]
fn round_trip() {
    let ivk = HybridIvk::from_fvk(&fvk(7), Scope::External);
    for j in [0u32, 1, 500] {
        let receiver = ivk.receiver_at(j);
        for (network, prefix) in [(NetworkType::Test, "utest1"), (NetworkType::Main, "u1")] {
            let s = encode_hybrid_only(&receiver, network).expect("encodes");
            assert!(s.starts_with(prefix), "{s}");
            assert_eq!(decode_hybrid_only(&s), Ok((network, receiver.clone())));
            // Deterministic.
            assert_eq!(encode_hybrid_only(&receiver, network).unwrap(), s);
        }
    }
}

/// The length of the address string, next to a conventional Orchard-only Unified Address for
/// the same payment address (FINDINGS U-08).
#[test]
fn length_next_to_a_conventional_orchard_address() {
    let fvk = fvk(7);
    let ivk = HybridIvk::from_fvk(&fvk, Scope::External);
    let receiver = ivk.receiver_at(0u32);
    let raw_orchard = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();

    for (network, hybrid_len, orchard_len) in [
        (NetworkType::Main, HYBRID_MAINNET, ORCHARD_MAINNET),
        (NetworkType::Test, HYBRID_TESTNET, ORCHARD_TESTNET),
    ] {
        let hybrid = encode_hybrid_only(&receiver, network).unwrap();
        let orchard = ua(vec![Receiver::Orchard(raw_orchard)], network);
        assert_eq!(hybrid.len(), hybrid_len, "hybrid-only, {network:?}");
        assert_eq!(orchard.len(), orchard_len, "Orchard-only, {network:?}");
        // Bech32 characters are ASCII: characters and bytes are the same count.
        assert!(hybrid.is_ascii() && orchard.is_ascii());
    }
}

/// For scale: an address whose single item is 1,227 bytes, the size a hybrid receiver would
/// have with a 1,184-byte ML-KEM-768 encapsulation key (FIPS 203) in place of the 992-byte
/// Xiphos public key. No such receiver is defined anywhere; only the length of the item
/// matters here, and it is carried under the same experimental typecode.
#[test]
fn length_with_an_item_the_size_of_an_ml_kem_768_key() {
    const ML_KEM_768_ENCAPSULATION_KEY: usize = 1184;
    let item = Receiver::Unknown {
        typecode: HYBRID_ORCHARD_RECEIVER_TYPECODE,
        data: vec![0x5a; 43 + ML_KEM_768_ENCAPSULATION_KEY],
    };
    let mainnet = ua(vec![item.clone()], NetworkType::Main);
    let testnet = ua(vec![item], NetworkType::Test);
    assert_eq!(mainnet.len(), ML_KEM_ITEM_MAINNET);
    assert_eq!(testnet.len(), ML_KEM_ITEM_TESTNET);
    // Relative to the Xiphos-768 hybrid-only address, in tenths of a percent.
    assert_eq!(
        (mainnet.len() - HYBRID_MAINNET) * 1000 / HYBRID_MAINNET,
        ML_KEM_EXTRA_PER_MILLE
    );
}

const ML_KEM_ITEM_MAINNET: usize = 2007;
const ML_KEM_ITEM_TESTNET: usize = 2011;
const ML_KEM_EXTRA_PER_MILLE: usize = 180;

// Characters in the address string, by direct measurement; see the test above.
const HYBRID_MAINNET: usize = 1700;
const ORCHARD_MAINNET: usize = 106;
const HYBRID_TESTNET: usize = 1704;
const ORCHARD_TESTNET: usize = 110;

/// Existing tooling reads the string as a Unified Address with one receiver of a type it
/// does not know: the hybrid receiver survives a decode and re-encode by `zcash_address`
/// alone, byte for byte.
#[test]
fn zcash_address_carries_the_receiver_as_an_unknown_item() {
    let receiver = HybridIvk::from_fvk(&fvk(7), Scope::External).receiver_at(0u32);
    let s = encode_hybrid_only(&receiver, NetworkType::Test).unwrap();

    assert!(s.parse::<ZcashAddress>().is_ok());

    let (network, revision, address) = unified::Address::decode(&s).unwrap();
    assert_eq!(network, NetworkType::Test);
    assert_eq!(revision, Revision::R0);
    let items = unified::Container::items_as_parsed(&address);
    assert_eq!(items.len(), 1);
    match &items[0] {
        Uitem::Data(Receiver::Unknown { typecode, data }) => {
            assert_eq!(*typecode, 0xFFFB);
            assert_eq!(*typecode, HYBRID_ORCHARD_RECEIVER_TYPECODE);
            assert_eq!(data.as_slice(), receiver.to_bytes().as_slice());
            assert_eq!(data.len(), 1035);
        }
        other => panic!("unexpected item {other:?}"),
    }
    assert_eq!(address.encode(&network), s);
}

#[test]
fn rejections() {
    let fvk = fvk(7);
    let ivk = HybridIvk::from_fvk(&fvk, Scope::External);
    let receiver = ivk.receiver_at(0u32);
    let good = encode_hybrid_only(&receiver, NetworkType::Test).unwrap();
    let raw_orchard = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
    let hybrid_item = |data: Vec<u8>| Receiver::Unknown {
        typecode: HYBRID_ORCHARD_RECEIVER_TYPECODE,
        data,
    };

    // A changed character: the container's checksum and F4Jumble catch it.
    let mut chars: Vec<char> = good.chars().collect();
    let i = chars.len() / 2;
    chars[i] = if chars[i] == 'q' { 'p' } else { 'q' };
    let changed: String = chars.into_iter().collect();
    assert!(matches!(
        decode_hybrid_only(&changed),
        Err(UaError::Container(_))
    ));
    assert!(matches!(
        decode_hybrid_only("not an address"),
        Err(UaError::Container(_))
    ));

    // F:211-212: a hybrid receiver that is not 1,035 bytes.
    for len in [1034usize, 1036, 43] {
        let mut data = receiver.to_bytes().to_vec();
        data.resize(len, 0);
        let s = ua(vec![hybrid_item(data)], NetworkType::Test);
        assert_eq!(
            decode_hybrid_only(&s),
            Err(UaError::Receiver(ReceiverError::Length)),
            "length {len}"
        );
    }

    // F:212-213: an invalid payment address inside the hybrid receiver.
    let mut data = receiver.to_bytes().to_vec();
    data[11..43].fill(0xff);
    let s = ua(vec![hybrid_item(data)], NetworkType::Test);
    assert_eq!(
        decode_hybrid_only(&s),
        Err(UaError::Receiver(ReceiverError::Address))
    );

    // Not hybrid-only: a conventional address, and one with both kinds of receiver.
    let s = ua(vec![Receiver::Orchard(raw_orchard)], NetworkType::Test);
    assert_eq!(decode_hybrid_only(&s), Err(UaError::NotHybridOnly));
    let s = ua(
        vec![
            Receiver::Orchard(raw_orchard),
            hybrid_item(receiver.to_bytes().to_vec()),
        ],
        NetworkType::Test,
    );
    assert_eq!(decode_hybrid_only(&s), Err(UaError::NotHybridOnly));

    // Another experimental typecode with the same bytes (0xFFFA is the hybrid Sapling one).
    let s = ua(
        vec![Receiver::Unknown {
            typecode: 0xFFFA,
            data: receiver.to_bytes().to_vec(),
        }],
        NetworkType::Test,
    );
    assert_eq!(decode_hybrid_only(&s), Err(UaError::NotHybridOnly));
}
