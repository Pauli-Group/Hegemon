//! All material in this suite is deterministic and disposable.
use bech32::{ToBase32, Variant};
use wallet::{
    address::RecoveredRecipient, IncomingViewingKey, RootSecret, ShieldedAddress, WalletError,
    WalletStore,
};

fn raw_text(bytes: &[u8]) -> String {
    bech32::encode("shca", bytes.to_base32(), Variant::Bech32m).unwrap()
}

#[test]
fn addresses_are_exactly_the_existing_v5_derivation() {
    let root = RootSecret::from_bytes([71; 32]);
    let keys = root.derive();
    for index in [0, 1, 47, u32::MAX] {
        let expected = keys.poseidon2_v8_address(index).unwrap().shielded_address();
        let actual = keys.address(index).unwrap().shielded_address();
        assert_eq!(actual, expected);
        let raw = actual.to_bytes().unwrap();
        assert_eq!(raw.len(), 1663);
        assert_eq!(&raw[..3], &[5, 7, 0]);
        assert_eq!(&raw[71..95], &expected.pk_auth_extension);
        let text = actual.encode().unwrap();
        assert_eq!(text.len(), 2672);
        assert_eq!(text, raw_text(&raw));
        assert_eq!(ShieldedAddress::decode(&text).unwrap(), expected);
        assert!(ShieldedAddress::decode(&text.to_ascii_uppercase()).is_err());
        let mut no_extension = serde_json::to_value(&actual).unwrap();
        no_extension
            .as_object_mut()
            .unwrap()
            .remove("pk_auth_extension");
        assert!(serde_json::from_value::<ShieldedAddress>(no_extension).is_err());
        for (version, suite) in [(3, 3), (3, 7), (4, 7), (5, 3), (5, 8)] {
            let mut injected = actual.clone();
            injected.version = version;
            injected.crypto_suite = suite;
            assert!(injected.to_bytes().is_err());
            assert!(injected.encode().is_err());
            assert!(bincode::serialize(&injected).is_err());
            assert!(serde_json::to_value(&injected).is_err());
            let mut bytes = raw.clone();
            bytes[0] = version;
            bytes[1..3].copy_from_slice(&suite.to_le_bytes());
            for len in [1663, 1639] {
                bytes.truncate(len);
                assert!(ShieldedAddress::from_bytes(&bytes).is_err());
                assert!(ShieldedAddress::decode(&raw_text(&bytes)).is_err());
            }
        }
    }
}

#[test]
fn old_note_metadata_remains_byte_exact_but_is_not_a_destination() {
    let a = RootSecret::from_bytes([17; 32])
        .derive()
        .poseidon2_v8_address(29)
        .unwrap()
        .shielded_address();
    let good = bincode::serialize(&a).unwrap();
    let meta: RecoveredRecipient = bincode::deserialize(&good).unwrap();
    assert_eq!(meta.current_address(), Some(a.clone()));
    assert_eq!(bincode::deserialize::<ShieldedAddress>(&good).unwrap(), a);
    // Frozen positional data in a wallet has a version, suite and index.
    // No public address decoder is used when loading the record.
    let mut stored = good;
    stored[..3].copy_from_slice(&[3, 3, 0]);
    stored[7 + 8 + 32 + 8 + 32 + 8..7 + 8 + 32 + 8 + 32 + 8 + 24].fill(0);
    let past: RecoveredRecipient = bincode::deserialize(&stored).unwrap();
    assert_eq!(bincode::serialize(&past).unwrap(), stored);
    assert!(past.current_address().is_none());
    assert!(bincode::deserialize::<ShieldedAddress>(&stored).is_err());
    let mut incomplete = serde_json::to_value(&a).unwrap();
    incomplete["pk_auth"] = serde_json::json!(vec![0u8; 32]);
    assert!(serde_json::from_value::<ShieldedAddress>(incomplete).is_err());
}

#[test]
fn full_and_watch_only_reopen_without_rekeying_or_exposing_scan_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("synthetic.full");
    let wp = tmp.path().join("synthetic.watch");
    let root = RootSecret::from_bytes([89; 32]);
    let keys = root.derive();
    let expected = |i| keys.poseidon2_v8_address(i).unwrap().shielded_address();
    let ivk = IncomingViewingKey::from_keys(&keys);
    let full = WalletStore::create_from_root(&path, "fixture", root).unwrap();
    assert_eq!(full.primary_address().unwrap(), expected(0));
    assert_eq!(full.next_address().unwrap(), expected(0));
    assert_eq!(full.reserve_internal_address().unwrap(), expected(1));
    assert_eq!(full.private_spend_address(23).unwrap(), expected(23));
    drop(full);
    let full = WalletStore::open(&path, "fixture").unwrap();
    assert_eq!(full.primary_address().unwrap(), expected(0));
    assert_eq!(full.next_address().unwrap(), expected(24));
    assert_eq!(full.signing_seed().unwrap(), [89; 32]);
    let watch = WalletStore::import_viewing_key(&wp, "fixture", ivk.clone()).unwrap();
    let prior = std::fs::read(&wp).unwrap();
    for result in [
        watch.primary_address(),
        watch.next_address(),
        watch.private_spend_address(0),
        watch.reserve_internal_address(),
    ] {
        assert!(matches!(result, Err(WalletError::WatchOnly)));
    }
    assert_eq!(watch.incoming_key().unwrap(), ivk);
    assert_eq!(std::fs::read(&wp).unwrap(), prior);
    drop(watch);
    let watch = WalletStore::open_read_only(&wp, "fixture").unwrap();
    assert!(matches!(
        watch.primary_address(),
        Err(WalletError::WatchOnly)
    ));
    assert_eq!(watch.incoming_key().unwrap(), ivk);
}
