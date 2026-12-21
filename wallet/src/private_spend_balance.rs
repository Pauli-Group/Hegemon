//! Read-only, exact native monetary inventory. No persisted wallet schema changes.
use super::*;
use synthetic_crypto::private_note_payload::NoteState;

type Digest = [u64; 7];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalanceAmount {
    pub atoms: u128,
    pub notes: u64,
}
impl BalanceAmount {
    fn add(&mut self, value: u64) -> Result<(), WalletError> {
        self.atoms = self
            .atoms
            .checked_add(u128::from(value))
            .ok_or(WalletError::InvalidState("wallet balance atom overflow"))?;
        self.notes = self.notes.checked_add(1).ok_or(WalletError::InvalidState(
            "wallet balance note count overflow",
        ))?;
        Ok(())
    }
}

/// Snapshot of the already-synced encrypted wallet, not a network balance query.
/// Available ordinary HGN excludes every live cross-route input reservation.
/// Conditional notes remain separate even when the wallet has their openings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivateSpendBalance {
    pub synced_height: u64,
    pub ordinary_available: BalanceAmount,
    pub ordinary_reserved: BalanceAmount,
    pub immature_coinbase: BalanceAmount,
    /// First eligible inclusion height (created height + 120), not release height.
    pub next_maturity_height: Option<u64>,
    /// Additional tip blocks before the next inclusion height can spend it.
    pub blocks_until_next_maturity: Option<u64>,
    pub htlc: BalanceAmount,
    pub policy: BalanceAmount,
    pub treasury_value: BalanceAmount,
    /// Accumulator bookkeeping notes never contribute monetary value.
    pub accumulator_notes: u64,
    /// Non-HGN inventory in each asset's own base units, never summed as HGN.
    pub non_native: BTreeMap<u64, BalanceAmount>,
    /// Watch-only snapshots fail closed with WalletError::WatchOnly because
    /// incoming viewing alone cannot establish complete private spend status.
    pub watch_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Ordinary,
    Htlc,
    Policy,
    TreasuryValue,
    Accumulator,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InventoryNote {
    position: u64,
    commitment: Digest,
    nullifier: Digest,
    value: u64,
    asset: u64,
    spent: bool,
    kind: Kind,
}

fn add_occurrence(
    rows: &mut BTreeMap<u64, InventoryNote>,
    row: InventoryNote,
) -> Result<(), WalletError> {
    if let Some(old) = rows.insert(row.position, row) {
        if old != row {
            return Err(WalletError::InvalidState(
                "conflicting wallet balance note occurrence",
            ));
        }
    }
    Ok(())
}
fn count_note(
    balance: &mut PrivateSpendBalance,
    note: &InventoryNote,
    reserved: &HashSet<Digest>,
) -> Result<(), WalletError> {
    if note.spent {
        return Ok(());
    }
    if note.kind == Kind::Accumulator {
        balance.accumulator_notes =
            balance
                .accumulator_notes
                .checked_add(1)
                .ok_or(WalletError::InvalidState(
                    "wallet balance note count overflow",
                ))?;
        return Ok(());
    }
    if note.asset != NATIVE_ASSET_ID {
        return balance
            .non_native
            .entry(note.asset)
            .or_default()
            .add(note.value);
    }
    match note.kind {
        Kind::Ordinary if reserved.contains(&note.nullifier) => {
            balance.ordinary_reserved.add(note.value)
        }
        Kind::Ordinary => balance.ordinary_available.add(note.value),
        Kind::Htlc => balance.htlc.add(note.value),
        Kind::Policy => balance.policy.add(note.value),
        Kind::TreasuryValue => balance.treasury_value.add(note.value),
        Kind::Accumulator => unreachable!(),
    }
}

impl WalletStore {
    pub fn private_spend_balance(&self) -> Result<PrivateSpendBalance, WalletError> {
        self.with_state(native_balance)
    }

    /// A single encrypted-store snapshot shared by the CLI and walletd. Never
    /// emit a fabricated zero when the native mirror is unavailable.
    pub fn private_spend_balance_json(&self) -> Result<serde_json::Value, WalletError> {
        self.with_state(|state| {
            let genesis = state.poseidon2_v8.canonical_hash(0);
            let tip = genesis.map(|_| state.poseidon2_v8.tip()).transpose()?;
            let watch = state.mode != WalletMode::Full || state.derived.is_none();
            let mut value = serde_json::json!({
                "available": false,
                "watch_only": watch,
                "synced_height": tip.map(|t| t.height),
                "synced_hash": tip.map(|t| hex::encode(t.block_hash)),
                "birthday_height": state.private_spend_birth.map(|(_, h, _)| h),
                "restore_search": state.private_spend_issued.restore_search.map(|(start,end)| serde_json::json!({"start":start,"end":end}))
            });
            if watch {
                return Ok(value);
            }
            let (Some(pin), Some(genesis)) = (&state.native_launch_context, genesis) else {
                return Ok(value);
            };
            if pin.current_context()?.genesis_hash() != genesis {
                return Err(WalletError::InvalidState(
                    "wallet mirror differs from the pinned genesis",
                ));
            }
            let b = native_balance(state)?;
            value["available"] = true.into();
            value["ordinary_available"] = amount_json(b.ordinary_available);
            value["ordinary_reserved"] = amount_json(b.ordinary_reserved);
            value["immature_coinbase"] = amount_json(b.immature_coinbase);
            value["next_maturity_height"] = b.next_maturity_height.into();
            value["blocks_until_next_maturity"] = b.blocks_until_next_maturity.into();
            value["htlc"] = amount_json(b.htlc);
            value["policy"] = amount_json(b.policy);
            value["treasury_value"] = amount_json(b.treasury_value);
            value["accumulator_notes"] = b.accumulator_notes.into();
            value["non_native"] = serde_json::Value::Object(
                b.non_native
                    .into_iter()
                    .map(|(asset, amount)| (asset.to_string(), amount_json(amount)))
                    .collect(),
            );
            Ok(value)
        })
    }
}

fn amount_json(amount: BalanceAmount) -> serde_json::Value {
    serde_json::json!({"atoms": amount.atoms.to_string(), "notes": amount.notes})
}

fn inventory(state: &WalletState) -> Result<BTreeMap<u64, InventoryNote>, WalletError> {
    let mut rows = BTreeMap::new();
    for (position, commitment, nullifier, value, asset, spent) in
        state.poseidon2_v8.balance_notes()?
    {
        add_occurrence(
            &mut rows,
            InventoryNote {
                position,
                commitment,
                nullifier,
                value,
                asset,
                spent,
                kind: Kind::Ordinary,
            },
        )?;
    }
    for note in &state.private_spend_notes {
        let payload = note.opening()?;
        let kind = match &payload.state {
            NoteState::Ordinary { .. } => Kind::Ordinary,
            NoteState::Htlc(_) => Kind::Htlc,
            NoteState::Policy(_) => Kind::Policy,
            NoteState::TreasuryValue(_) => Kind::TreasuryValue,
            NoteState::TreasuryAccumulator(_) => Kind::Accumulator,
        };
        add_occurrence(
            &mut rows,
            InventoryNote {
                position: note.position,
                commitment: note.commitment,
                nullifier: note.nullifier,
                value: payload.note.value,
                asset: payload.note.asset_id,
                spent: note.spent,
                kind,
            },
        )?;
    }
    Ok(rows)
}

impl WalletStore {
    /// Choose spendable HGN from the same canonical inventory as the balance.
    /// This is only a selection. The journal rechecks ownership and reservations.
    pub fn private_spend_payment_inputs(
        &self,
        debit: u64,
        requested: &[u64],
    ) -> Result<Vec<u64>, WalletError> {
        self.with_state(|state| {
            if state.mode != WalletMode::Full || state.derived.is_none() {
                return Err(WalletError::WatchOnly);
            }
            select_payment(
                inventory(state)?.into_values(),
                &state.reserved_poseidon2_v8_nullifiers(),
                debit,
                requested,
            )
        })
    }
}

fn select_payment(
    rows: impl Iterator<Item = InventoryNote>,
    reserved: &HashSet<Digest>,
    debit: u64,
    requested: &[u64],
) -> Result<Vec<u64>, WalletError> {
    if debit == 0 || requested.len() > 2 || (requested.len() == 2 && requested[0] == requested[1]) {
        return Err(WalletError::InvalidState(
            "invalid payment or input selection",
        ));
    }
    let mut notes: Vec<_> = rows
        .filter(|n| {
            n.kind == Kind::Ordinary
                && n.asset == NATIVE_ASSET_ID
                && !n.spent
                && n.value > 0
                && !reserved.contains(&n.nullifier)
                && (requested.is_empty() || requested.contains(&n.position))
        })
        .map(|n| (n.value, n.position))
        .collect();
    if !requested.is_empty() && notes.len() != requested.len() {
        return Err(WalletError::InvalidState("selected HGN input unavailable"));
    }
    let total = notes.iter().try_fold(0u64, |sum, n| sum.checked_add(n.0));
    if let Some(available) = total.filter(|&sum| sum < debit) {
        return Err(WalletError::InsufficientFunds {
            needed: debit,
            available,
        });
    }
    if !requested.is_empty() {
        total.ok_or(WalletError::InvalidState("selected input sum overflow"))?;
        return Ok(requested.to_vec());
    }

    // Prefer a single input. Otherwise find the smallest sufficient pair
    // in linear time after sorting. Position breaks equal-value ties.
    notes.sort_unstable();
    if let Some(&(_, position)) = notes.iter().find(|n| n.0 >= debit) {
        return Ok(vec![position]);
    }
    let (mut left, mut right) = (0, notes.len().saturating_sub(1));
    let mut best = None;
    while left < right {
        let (a, b) = (notes[left], notes[right]);
        let total = u128::from(a.0) + u128::from(b.0);
        if total < u128::from(debit) {
            left += 1;
        } else {
            let pair = (total, a.1, b.1);
            if total <= u128::from(u64::MAX) && best.is_none_or(|old| pair < old) {
                best = Some(pair);
            }
            right -= 1;
        }
    }
    best.map(|(_, a, b)| vec![a, b])
        .ok_or(WalletError::InvalidState(
            "no one or two available ordinary HGN notes cover the amount and fee",
        ))
}

fn native_balance(state: &WalletState) -> Result<PrivateSpendBalance, WalletError> {
    if state.mode != WalletMode::Full || state.derived.is_none() {
        return Err(WalletError::WatchOnly);
    }
    let tip = state.poseidon2_v8.tip()?;
    let next_inclusion = tip
        .height
        .checked_add(1)
        .ok_or(WalletError::InvalidState("wallet balance height overflow"))?;
    let mut balance = PrivateSpendBalance {
        synced_height: tip.height,
        ..Default::default()
    };
    // This is the selector's complete live reservation union: ordinary,
    // private spend, HTLC, asset spend/recovery, and treasury multisig.
    let reserved = state.reserved_poseidon2_v8_nullifiers();
    let rows = inventory(state)?;
    for note in rows.values() {
        count_note(&mut balance, note, &reserved)?;
    }
    for (value, asset, maturity) in state.poseidon2_v8.immature_owned_rewards()? {
        if maturity <= next_inclusion {
            return Err(WalletError::InvalidState(
                "overdue wallet reward maturity queue",
            ));
        }
        if asset != NATIVE_ASSET_ID {
            balance.non_native.entry(asset).or_default().add(value)?;
            continue;
        }
        balance.immature_coinbase.add(value)?;
        balance.next_maturity_height = Some(
            balance
                .next_maturity_height
                .map_or(maturity, |h| h.min(maturity)),
        );
    }
    balance.blocks_until_next_maturity = balance
        .next_maturity_height
        .map(|height| height - next_inclusion);
    Ok(balance)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_balance_json_exact_atoms_and_unavailable_are_distinct() {
        let amount = amount_json(BalanceAmount {
            atoms: u128::MAX,
            notes: 12,
        });
        assert_eq!(amount["atoms"], u128::MAX.to_string());
        assert_eq!(amount["notes"], 12);
        let dir = tempfile::tempdir().unwrap();
        let store = WalletStore::create_full_if_missing(dir.path().join("wallet"), "test").unwrap();
        let offline = store.private_spend_balance_json().unwrap();
        assert_eq!(offline["available"], false);
        assert!(offline.get("ordinary_available").is_none());
        store.ensure_poseidon2_v8_genesis([5; 32]).unwrap();
        assert_eq!(
            store.private_spend_balance_json().unwrap()["available"],
            false
        );
        let ctx =
            crate::poseidon2_v8_sync::LaunchWalletContext::new([6; 32], [5; 32], [7; 64], 1, 100)
                .unwrap();
        store
            .initialize_pinned_launch_context_for_retained_test(ctx)
            .unwrap();
        let pinned = store.private_spend_balance_json().unwrap();
        assert_eq!(pinned["available"], true);
        assert_eq!(pinned["ordinary_available"]["atoms"], "0");
        assert_eq!(pinned["synced_hash"], hex::encode([5; 32]));
    }

    fn note(position: u64, value: u64, kind: Kind) -> InventoryNote {
        InventoryNote {
            position,
            commitment: [position + 1; 7],
            nullifier: [position + 2; 7],
            value,
            asset: NATIVE_ASSET_ID,
            spent: false,
            kind,
        }
    }
    #[test]
    fn payment_inputs_prefer_one_then_least_change_and_honor_explicit_order() {
        let rows = [
            note(5, 8, Kind::Ordinary),
            note(3, 5, Kind::Ordinary),
            note(2, 4, Kind::Ordinary),
            note(4, 8, Kind::Ordinary),
        ];
        let choose = |debit, inputs: &[u64]| {
            select_payment(rows.into_iter(), &HashSet::new(), debit, inputs)
        };
        assert_eq!(choose(5, &[]).unwrap(), [3]);
        assert_eq!(choose(6, &[]).unwrap(), [4]);
        assert_eq!(choose(9, &[]).unwrap(), [2, 3]);
        assert_eq!(choose(10, &[]).unwrap(), [2, 4]);
        assert_eq!(choose(10, &[5, 3]).unwrap(), [5, 3]);
        assert!(choose(17, &[]).is_err()); // Requires three notes.
        assert!(matches!(
            choose(26, &[]),
            Err(WalletError::InsufficientFunds { available: 25, .. })
        ));
        for invalid in [&[2, 2][..], &[5, 3, 2], &[2, 7], &[3]] {
            assert!(choose(8, invalid).is_err());
        }
    }

    #[test]
    fn payment_inputs_exclude_non_ordinary_spent_reserved_and_overflow() {
        let mut spent = note(0, 9, Kind::Ordinary);
        spent.spent = true;
        let mut foreign = note(2, 9, Kind::Ordinary);
        foreign.asset = 7;
        let locked = note(1, 9, Kind::Ordinary);
        let reserved = HashSet::from([locked.nullifier]);
        let rows = [
            spent,
            locked,
            foreign,
            note(3, 9, Kind::Htlc),
            note(4, 9, Kind::Policy),
            note(5, 9, Kind::TreasuryValue),
            note(6, 9, Kind::Accumulator),
            note(7, 0, Kind::Ordinary),
            note(8, 12, Kind::Ordinary),
        ];
        for position in 0..8 {
            assert!(select_payment(rows.into_iter(), &reserved, 9, &[position]).is_err());
        }
        assert_eq!(
            select_payment(rows.into_iter(), &reserved, 9, &[]).unwrap(),
            [8]
        );
        let big = [
            note(0, u64::MAX - 1, Kind::Ordinary),
            note(1, 2, Kind::Ordinary),
        ];
        for positions in [&[][..], &[0, 1]] {
            assert!(select_payment(big.into_iter(), &HashSet::new(), u64::MAX, positions).is_err());
        }
    }

    #[test]
    fn private_spend_balance_exact_categories_exclude_spent_conditional_and_accumulator() {
        let mut balance = PrivateSpendBalance::default();
        let reserved: HashSet<_> = [[3; 7]].into_iter().collect();
        let mut spent = note(2, u64::MAX, Kind::Ordinary);
        spent.spent = true;
        let mut foreign = note(7, 19, Kind::Policy);
        foreign.asset = 7;
        let mut foreign2 = note(8, 23, Kind::Ordinary);
        foreign2.asset = 8;
        for row in [
            note(0, u64::MAX, Kind::Ordinary),
            note(1, 11, Kind::Ordinary),
            spent,
            note(3, 13, Kind::Htlc),
            note(4, 17, Kind::Policy),
            note(5, 29, Kind::TreasuryValue),
            note(6, 101, Kind::Accumulator),
            foreign,
            foreign2,
            note(9, u64::MAX, Kind::Ordinary),
        ] {
            count_note(&mut balance, &row, &reserved).unwrap();
        }
        assert_eq!(
            balance.ordinary_available,
            BalanceAmount {
                atoms: 2 * u128::from(u64::MAX),
                notes: 2
            }
        );
        assert_eq!(
            balance.ordinary_reserved,
            BalanceAmount {
                atoms: 11,
                notes: 1
            }
        );
        assert_eq!(balance.htlc.atoms, 13);
        assert_eq!(balance.policy.atoms, 17);
        assert_eq!(balance.treasury_value.atoms, 29);
        assert_eq!(balance.accumulator_notes, 1);
        assert_eq!(balance.non_native[&7].atoms, 19);
        assert_eq!(balance.non_native[&8].atoms, 23);
    }
    #[test]
    fn private_spend_balance_deduplicates_equal_representation_and_rejects_conflicts() {
        let mut rows = BTreeMap::new();
        let row = note(0, 41, Kind::Ordinary);
        add_occurrence(&mut rows, row).unwrap();
        add_occurrence(&mut rows, row).unwrap();
        assert_eq!(rows.len(), 1);
        let mut other = row;
        other.spent = true;
        assert!(add_occurrence(&mut rows, other).is_err());
    }
    #[test]
    fn private_spend_balance_watch_only_is_not_reported_as_zero_available() {
        let directory = tempfile::tempdir().unwrap();
        let root = RootSecret::from_bytes([81; 32]);
        let store = WalletStore::import_viewing_key(
            directory.path().join("view.wallet"),
            "test",
            IncomingViewingKey::from_keys(&root.derive()),
        )
        .unwrap();
        assert!(matches!(
            store.private_spend_balance(),
            Err(WalletError::WatchOnly)
        ));
        assert!(matches!(
            store.private_spend_payment_inputs(1, &[]),
            Err(WalletError::WatchOnly)
        ));
    }
}
