//! Wallet-local display metadata shared by the daemon and the standalone CLI.
//! Do not serialize the encrypted journal, payloads, witnesses or nullifiers.
use super::{PrivateSpendAttemptView, WalletError, WalletMode, WalletStore};
use protocol_versioning::launch_reference_policy::LAUNCH_REFERENCE_WINDOW;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use synthetic_crypto::private_note_payload::NoteState;

fn attempt_json(attempt: PrivateSpendAttemptView) -> Value {
    json!({
        "attempt_id": hex::encode(attempt.id),
        "tx_id": attempt.tx_id.map(hex::encode),
        "created_at_ms": attempt.created_at_ms,
        "status": attempt.status,
        "reference_parent_height": attempt.reference_parent_height,
        // This is only an upper bound. Individual operations can expire sooner.
        "last_possible_inclusion": attempt.reference_parent_height
            .saturating_add(LAUNCH_REFERENCE_WINDOW)
            .saturating_add(1),
        "reservation_active": attempt.reservation_active,
        "inputs_consumed": attempt.inputs_consumed,
        "mined_in": attempt.mined_in.map(|(height, hash)| json!({
            "height": height,
            "block_hash": hex::encode(hash),
        })),
    })
}

struct NoteRow {
    position: u64,
    kind: &'static str,
    asset_id: u64,
    atoms: u64,
    commitment: [u64; 7],
    created_height: u64,
    created_block_hash: [u8; 32],
    spent: bool,
    reserved: bool,
}

impl NoteRow {
    fn insert(self, rows: &mut BTreeMap<u64, Value>) -> Result<(), WalletError> {
        // The wire commitment is seven little-endian words. Positions, not
        // commitments, identify distinct occurrences in the canonical tree.
        let commitment = self.commitment.map(u64::to_le_bytes);
        let row = json!({
            "position": self.position,
            "kind": self.kind,
            "asset_id": self.asset_id.to_string(),
            "atoms": self.atoms.to_string(),
            "commitment": hex::encode(commitment.as_flattened()),
            "created_height": self.created_height,
            "created_block_hash": hex::encode(self.created_block_hash),
            "spent": self.spent,
            "reserved": self.reserved && !self.spent,
        });
        if let Some(existing) = rows.get(&self.position) {
            if existing != &row {
                return Err(WalletError::InvalidState(
                    "conflicting native history entries",
                ));
            }
        } else {
            rows.insert(self.position, row);
        }
        Ok(())
    }
}

impl WalletStore {
    pub fn private_spend_attempts_json(&self) -> Result<Value, WalletError> {
        Ok(Value::Array(
            self.private_spend_attempts()?
                .into_iter()
                .map(attempt_json)
                .collect(),
        ))
    }

    /// Return local canonical notes, including change. Immature rewards have
    /// no tree position yet and are reported separately in the balance.
    pub fn private_spend_notes_json(&self, include_spent: bool) -> Result<Value, WalletError> {
        self.with_state(|state| {
            if state.mode != WalletMode::Full || state.derived.is_none() {
                return Err(WalletError::WatchOnly);
            }
            let reserved = state.reserved_poseidon2_v8_nullifiers();
            let mut rows = BTreeMap::new();
            for n in state.poseidon2_v8.history_notes() {
                let n = n?;
                if n.spent && !include_spent {
                    continue;
                }
                NoteRow {
                    position: n.position,
                    kind: "ordinary",
                    asset_id: n.asset_id,
                    atoms: n.value,
                    commitment: n.commitment,
                    created_height: n.created_height,
                    created_block_hash: n.created_block_hash,
                    spent: n.spent,
                    reserved: reserved.contains(&n.nullifier),
                }
                .insert(&mut rows)?;
            }
            for n in &state.private_spend_notes {
                if n.spent && !include_spent {
                    continue;
                }
                let payload = n.opening()?;
                let kind = match &payload.state {
                    NoteState::Ordinary { .. } => "ordinary",
                    NoteState::Htlc(_) => "htlc",
                    NoteState::Policy(_) => "policy",
                    NoteState::TreasuryValue(_) => "treasury-value",
                    NoteState::TreasuryAccumulator(_) => "accumulator",
                };
                NoteRow {
                    position: n.position,
                    kind,
                    asset_id: payload.note.asset_id,
                    atoms: payload.note.value,
                    commitment: n.commitment,
                    created_height: n.created_height,
                    created_block_hash: n.created_block_hash,
                    spent: n.spent,
                    reserved: reserved.contains(&n.nullifier),
                }
                .insert(&mut rows)?;
            }
            Ok(Value::Array(rows.into_values().collect()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::PrivateSpendAttemptStatus;

    #[test]
    fn notes_preserve_exact_values_wire_order_and_distinct_positions() {
        let mut rows = BTreeMap::new();
        let row = |position, atoms| NoteRow {
            position,
            kind: "ordinary",
            asset_id: 0,
            atoms,
            commitment: [1, 2, 3, 4, 5, 6, 7],
            created_height: 9,
            created_block_hash: [8; 32],
            spent: false,
            reserved: true,
        };
        for position in [9, 10, 9] {
            row(position, u64::MAX).insert(&mut rows).unwrap();
        }
        assert_eq!(rows.len(), 2);
        let n = &rows[&9];
        assert_eq!(n["atoms"], u64::MAX.to_string());
        assert_eq!(n["reserved"], true);
        assert_eq!(n["commitment"].as_str().unwrap().len(), 112);
        assert!(n["commitment"]
            .as_str()
            .unwrap()
            .starts_with("010000000000000002"));
        assert!(n.get("nullifier").is_none());
        assert!(n.get("opening").is_none());
        assert!(row(9, 12).insert(&mut rows).is_err());
    }

    #[test]
    fn native_attempts_keep_local_time_and_id_separate_from_inclusion() {
        let mut attempt = PrivateSpendAttemptView {
            id: [0xab; 32],
            created_at_ms: None,
            tx_id: None,
            status: PrivateSpendAttemptStatus::SubmissionUncertain,
            reference_parent_height: 21,
            reservation_active: true,
            mined_in: None,
            inputs_consumed: false,
        };
        let old = attempt_json(attempt.clone());
        assert_eq!(old["attempt_id"], "ab".repeat(32));
        assert_eq!(old["status"], "SubmissionUncertain");
        assert!(old["created_at_ms"].is_null());
        assert!(old["tx_id"].is_null());
        assert!(old["mined_in"].is_null());
        attempt.created_at_ms = Some(500);
        attempt.tx_id = Some([0x12; 48]);
        attempt.mined_in = Some((22, [0xa1; 32]));
        let mined = attempt_json(attempt);
        assert_eq!(mined["tx_id"], "12".repeat(48));
        assert_eq!(mined["created_at_ms"], 500);
        assert_eq!(mined["mined_in"]["height"], 22);
        assert_eq!(mined["mined_in"]["block_hash"], "a1".repeat(32));
    }
}
