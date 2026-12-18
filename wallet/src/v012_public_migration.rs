//! In-memory record and wire checks using only a published destination.
//! No wallet store, spending or viewing material, or signing operation.
use super::{deserialize_exact, NoteSource, TrackedNote, TrackedNoteBeforeNoteSource};
use crate::{
    address::RecoveredRecipient, parse_recipients, private_spend::IssuedPrivateSpendAddresses,
    solo_payout::SoloPayoutSchedule, NoteCiphertext, RecipientSpec, ShieldedAddress,
};
use bech32::{ToBase32, Variant};
use serde_json::json;

fn funding_address() -> String {
    let manifest: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config/testnet/0.11/network-manifest.json"
    )))
    .unwrap();
    manifest["funding_address"].as_str().unwrap().to_owned()
}

fn check_payment_and_payout(text: &str, accepted: bool) {
    let recipient = RecipientSpec {
        address: text.to_owned(),
        value: 1,
        asset_id: 0,
        memo: None,
    };
    let chain = [17u8; 32];
    let schedule = json!({
        "format": "hegemon-solo-payout-v1",
        "chain_id": hex::encode(chain),
        "first_height": 1,
        "addresses": [text],
    });
    assert_eq!(ShieldedAddress::decode(text).is_ok(), accepted);
    assert_eq!(parse_recipients(&[recipient]).is_ok(), accepted);
    assert_eq!(
        SoloPayoutSchedule::from_json(&serde_json::to_vec(&schedule).unwrap(), chain).is_ok(),
        accepted
    );
}

#[test]
fn v012_only_canonical_v5_can_be_paid() {
    let text = funding_address();
    let valid = ShieldedAddress::decode(&text).unwrap();
    let raw = valid.to_bytes().unwrap();
    assert_eq!((text.len(), raw.len()), (2672, 1663));
    assert_eq!(valid.encode().unwrap(), text);
    check_payment_and_payout(&text, true);
    check_payment_and_payout(&text.to_ascii_uppercase(), false);
    check_payment_and_payout(&format!(" {text}"), false);

    for (version, suite) in [(3, 3), (3, 7), (4, 7), (5, 3)] {
        let mut typed = valid.clone();
        typed.version = version;
        typed.crypto_suite = suite;
        assert!(typed.encode().is_err());
        assert!(bincode::serialize(&typed).is_err());
        let mut full = raw.clone();
        full[0] = version;
        full[1..3].copy_from_slice(&suite.to_le_bytes());
        // The retired short wire form omitted the 24-byte extension
        // before the ML-KEM public key, not the tail of that key.
        let short = [&full[..71], &full[95..]].concat();
        for bytes in [short, full] {
            assert!(ShieldedAddress::from_bytes(&bytes).is_err());
            let encoded = bech32::encode("shca", bytes.to_base32(), Variant::Bech32m).unwrap();
            check_payment_and_payout(&encoded, false);
        }
    }
}

#[test]
fn v012_migrate_historical_note_without_promoting_its_recipient() {
    let current = ShieldedAddress::decode(&funding_address()).unwrap();
    let raw = current.to_bytes().unwrap();
    // Independently encode the old positional bincode layout. Old stored
    // metadata always contained the extension, even for a short wire address.
    let recipient = (
        3u8,
        3u16,
        37u32,
        &raw[7..39],
        &raw[39..71],
        vec![0u8; 24],
        &raw[95..],
    );
    let metadata = bincode::serialize(&recipient).unwrap();
    assert!(deserialize_exact::<ShieldedAddress>(&metadata).is_err());
    let recovered = deserialize_exact::<RecoveredRecipient>(&metadata).unwrap();
    assert!(recovered.current_address().is_none());
    let plaintext = (42u64, 0u64, vec![1u8; 32], vec![2u8; 32], vec![19u8]);
    let data = (
        42u64,
        0u64,
        &raw[7..39],
        &raw[39..71],
        vec![1u8; 32],
        vec![2u8; 32],
    );
    let note = (37u32, plaintext, data, recipient);
    let old = bincode::serialize(&(note, 8u64, 9u64, Some(vec![23u8; 48]), true, false)).unwrap();
    // This is the same conversion used by the V6–V9 store decoders.
    let migrated =
        TrackedNote::from(deserialize_exact::<TrackedNoteBeforeNoteSource>(&old).unwrap());
    let new = bincode::serialize(&migrated).unwrap();
    let reloaded = deserialize_exact::<TrackedNote>(&new).unwrap();
    assert_eq!(reloaded.source, NoteSource::Unknown);
    assert_eq!(reloaded.note.address, recovered);
    assert!(reloaded.note.address.current_address().is_none());
    assert_eq!(reloaded.note.note.value, 42);
    assert_eq!(reloaded.nullifier, Some([23; 48]));
    assert_eq!(
        bincode::serialize(&TrackedNoteBeforeNoteSource::from(reloaded)).unwrap(),
        old
    );
    assert!(deserialize_exact::<TrackedNoteBeforeNoteSource>(&new).is_err());
    assert!(deserialize_exact::<TrackedNoteBeforeNoteSource>(&old[..old.len() - 1]).is_err());
}

#[test]
fn v012_preserve_sequential_and_sparse_issuance_on_record_round_trip() {
    assert!(IssuedPrivateSpendAddresses::from_legacy_issued_count(0).contains(0));
    let mut issued = IssuedPrivateSpendAddresses::from_legacy_issued_count(3);
    issued.record_issued(1);
    issued.record_issued(37);
    let encoded = bincode::serialize(&issued).unwrap();
    let restored = deserialize_exact::<IssuedPrivateSpendAddresses>(&encoded).unwrap();
    assert_eq!(restored.issued_indices().collect::<Vec<_>>(), [0, 1, 2, 37]);
    assert!(!restored.contains(3));
    assert_eq!(bincode::serialize(&restored).unwrap(), encoded);
}

#[test]
fn v012_historical_ciphertext_framing_remains_readable() {
    // Framing only. No encrypted wallet, decryption or ownership claim.
    let mut bytes = vec![0u8; crate::notes::CHAIN_CIPHERTEXT_SIZE + 1568];
    bytes[..7].copy_from_slice(&[3, 3, 0, 37, 0, 0, 0]);
    let note = NoteCiphertext::from_da_bytes(&bytes).unwrap();
    assert_eq!(note.to_da_bytes().unwrap(), bytes);
    let chain = note.to_chain_bytes().unwrap();
    assert_eq!(NoteCiphertext::from_chain_bytes(&chain).unwrap(), note);
    bytes[1] = 7;
    assert!(NoteCiphertext::from_da_bytes(&bytes).is_err());
}
