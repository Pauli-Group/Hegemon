# Testnet shielded HGN deposits

This [Milestone 4 experiment](https://github.com/willpiam/hegemon-ethereum-bridge/blob/master/hegemon-to-ethereum-relay-implementation/milestones.md#4c-settle-a-deposit-on-sepolia) has a single scheduled test route. It tests one-way settlement with valueless tokens. There is no withdrawal or refund. The original local test uses Anvil (31337). The dedicated bridge testnet targets Sepolia (11155111) with deposits disabled until **block 472** in the opt-in upgrade.

## Dedicated testnet and scheduled activation

The [schedule](../protocol/kernel/src/bridge/bridge_deposit/schedule.rs) identifies the [launch manifest](../node/testdata/bridge-deposit/bridge-4c-manifest.json), genesis and chain ID. The wallet checks this identity at reservation, journal recovery, delivery and scanning. The node checks the same authority at admission, mining, peer import and replay. The candidate block height determines the rule on each branch. The original Anvil route requires a node test build with `bridge-deposit-fixtures`.

`RELEASE = None` disables the dedicated route even in a node built with `bridge-deposit-testnet`. There is no environment or RPC override. The extra `bridge-4c-sepolia` feature sets those three values at compile time. The proof commits to the trusted route. A caller cannot select a different chain ID, recipient or contract for an existing proof. The [public vector](https://github.com/willpiam/hegemon-ethereum-bridge/blob/ebd9cd485e69865d4b82fd6b3923f332c3f72e07/hegemon-to-ethereum-relay-implementation/evidence/m4/deposits.json) covers both destination encodings.

From a clean checkout with Rust 1.91.1 and locked dependencies available offline, run the following checks.

```bash
cargo test --release --locked --offline -p protocol-kernel --features bridge-deposit-testnet bridge_deposit
cargo test --release --locked --offline -p hegemon-node --lib --features bridge-deposit-fixtures deposit
python3 scripts/rehearse-bridge-4c.py
```

The [rehearsal](../scripts/rehearse-bridge-4c.py) copies only build inputs into a temporary directory. It uses a synthetic settlement address (20 bytes of `4c`) and height 121, the first possible mature spend. It advances the disposable process's view of wall time by one day so that even a new genesis permits historical test mining. It keeps the original timestamps, difficulty rules and future-skew check. No service, network task or listener starts. The real node clocks and the live release remain unchanged.

Inside the test, `WalletStore::submit_local_deposit` journals the exact spend before invoking the sender. `deposit_submit_request` builds the single object argument for `hegemon_submitAction`. The native dispatcher requires private loopback RPC in unsafe mode. The launch peers use more restrictive modes. The upgraded author uses private loopback submission and the validator stays in safe mode. The test loses the first acknowledgement, reopens the encrypted wallet, sends identical bytes again and checks the returned action ID and the single pending entry. The public RPC never accepts this action. The rehearsal exercises the dispatcher in process. The dedicated client below supplies the private transport.

### Local result on 29 December 2026

A reward of 400,000,000 atoms funded a 100,000,000-atom lock, 2,000-atom fee and 299,998,000 atoms of shielded change. The first branch included the action at 121. A heavier fork removed it. Reusing the same bytes at 129 preserved the deposit ID and changed its inclusion coordinates. A fresh peer followed the shorter, higher-work branch at 131 over the old branch at 132. These results apply only to the disposable source-chain rehearsal.

## Dedicated release at 472

[Seven finalized Sepolia checkpoints](https://github.com/willpiam/hegemon-ethereum-bridge/tree/2f9fa7d/hegemon-to-ethereum-relay-implementation/evidence/m4/4c/trial) passed the publication checks. The [settlement contract](https://sepolia.etherscan.io/address/0x6069DAE91c8d04B1C9b409d96dd976CBaBd6AA7F#code) is the sole authorized destination on chain 11155111. The release pins the v1 relation identifier printed below. A rewind below 472 restores the previous rule. The manifest, genesis and header rules stay fixed.

From this feature branch with Rust 1.91.1, build both programs together.

```bash
cargo test --release --locked --offline -p protocol-kernel --features bridge-4c-sepolia bridge_deposit
cargo test --release --locked --offline -p hegemon-node --lib --features bridge-4c-sepolia,bridge-deposit-fixtures dedicated_release_checks_height_and_authority
cargo build --release --locked --offline -p hegemon-node -p wallet --bin hegemon-node --bin private-spend --features hegemon-node/bridge-4c-sepolia,wallet/bridge-4c-sepolia
```

The author has an empty seed list. The validator uses only `HEGEMON_SEEDS=127.0.0.1:30441`. This pair is isolated from the shared network. Keep NTP or chrony active. Restore and check a copy of both stores with the miner stopped before upgrading in place. Preserve the original wallet, earlier binaries and an offline snapshot. Once activated, continue using the same height schedule even during recovery.

The dedicated wallet command accepts only the private validator at `http://127.0.0.1:19442` and submits to the author at `http://127.0.0.1:19441`. A fresh post-activation relay checkpoint must match the public data before the operator invokes it. Use the dedicated full test wallet with a closed passphrase pipe, the launch manifest and the pinned genesis. The final arguments are `--development-local-candidate bridge4c --recipient 0x…`. This one-shot command spends one mature reward to lock 100,000,000 atoms and pay 2,000 atoms in fees. Run it with the same recipient to reconcile or retry the stored action. A different recipient fails. There is no release or timeout refund.

## Live local experiment

Follow the [4B.2 runbook](https://github.com/willpiam/hegemon-ethereum-bridge/blob/master/hegemon-to-ethereum-relay-implementation/scripts/m4/LIVE.md)
to run the ignored `live_bridge_worker` test as three processes. Each run
starts with a new disposable full wallet and separate miner and validator
databases. Keep the directory private. The validator publishes checked headers and
ordered messages to `public/<height>` and advances `public/head.json` last.
The claimant reads those projections over a paginated loopback service
alongside its local Anvil connection. The wallet
password is a test constant. Never use this wallet outside the experiment.

Keep NTP or chrony enabled. The isolated run has zero network peers and no
seeds. For shared mining only, all miners must use the same approved
`HEGEMON_SEEDS="hegemon.pauli.group:30333,devnet.hegemonprotocol.com:30333"`
to avoid forks.

## Original 4B network

The original Anvil fixture uses the [public development manifest](../node/testdata/bridge-deposit/development-manifest.json) retrieved from [the Hegemon testnet](https://testnet.hegemonprotocol.com/) on 23 December 2026. It validates the manifest, recomputes its digest, chain ID and genesis hash, and checks all three against the [validator’s manifest digest](../node/src/native/launch_v8_verifier/bridge_deposit.rs) and the [route shared with the wallet](../protocol/kernel/src/bridge/bridge_deposit.rs). The fixture contains public network parameters only. All balances and block history used by the tests are local.

| Pin | Value |
| --- | --- |
| Hegemon chain ID | `0xc76f13d908fd004f83314f759ac46ac5cb8ecb66a558fdc8d4d2f013e87bfe86` |
| Genesis block | `0x4a815cc3651a6c042e6b088b7aaeba73eb9328792cd8bb242a909e1eab99c279` |
| Local Anvil probe on 31337 | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |

For an independent check, make read-only JSON-RPC calls to the testnet. Compare `hegemon_nodeConfig` with the fixture, then call `chain_getBlockHash` with `[0]` and `chain_getHeader` with the returned hash. Check the private spend relation against `hegemon_privateSpendParameters`. At block 5,081 the chain ID and consensus rules still matched genesis. The testnet permits ordinary private spends. It has no active deposit rule.

## What runs

1. The [wallet](../wallet/src/private_spend_build/bridge_deposit.rs) uses two ordinary shielded input slots and two encrypted change slots. The depositor names a nonzero 20-byte recipient and a positive amount of native HGN. The wallet refuses a different source identity, genesis or settlement address before proving.
2. The [kernel](../protocol/kernel/src/bridge/bridge_deposit.rs) derives the two tags, deposit ID and authorization digest (intent) from the public statement. The intent is authenticated by the spend proof. There is no separate relayer signature. Block height and message index affect the message hash only.
3. The [testnet proof](../circuits/transaction/src/proof/bridge_deposit.rs) verifies the debit with the same shielded note commitments, membership paths and nullifiers as the ordinary private spend. Three extra constraints require ordinary mode and disable bounded policy creation and spending. The base source digest is checked before the verifier uses the pinned input layout. An owner cannot redirect an ordinary proof by attaching payment metadata.
4. The [native validator](../node/src/native/launch_v8_verifier/bridge_deposit.rs) reconstructs the pending action, checks its fee and ciphertext commitments, checks the canonical reference, verifies the proof and derives one message per lock. The V8 state store enforces the usual input freshness and reference window. The local harness checks the header's message count and all 48 root bytes. It commits the spent markers, change commitments and per-block lock journal in a single sled transaction. Detaching a deposit block removes those effects together.

The proof enforces `inputs = change + fee + locked atoms`. Fee plus locked atoms must fit 56 bits. Only the fee is eligible for the miner reward. The journal records the lock. There is no key that can spend it.

The transcript retains the first 77 public words including the actual fee. It uses the last nine words for a disjoint deposit marker plus the amount and eight 48-bit limbs holding the complete 48-byte intent. The inner relation requires zero secret disclosure. Its balance equation uses the total debit, derived again by the verifier. This experiment reuses the existing Smallwood engine. It has no new release approval or independent security review.

## Wire format and privacy

The local candidate uses shielded family 1 and action and circuit ID 0x4442. The 36-byte prefix is ASCII `HGBDAX01`, the 20-byte recipient and an eight-byte little-endian amount. The remainder is the existing private spend carrier with the testnet relation digest. The carrier includes two 2,608-byte encrypted outputs. The native verifier requires its exact proof frame. The complete action body stays within the existing private carrier limit.

The public message uses application family bytes `BD` and a 215-byte payload. Each tag comes from one of the already-public spend nullifiers. The ID uses both sorted tags. The ordinal at payload offsets 136 and 137 is a little-endian u16 fixed at zero. A spend authorizes exactly one deposit. Its position among the block's messages can change on re-inclusion. Retry from the original journal entry. A newly randomized dummy can change the ID. Settlement consumes both tags as well as the ID, even across verifier changes.

The local v1 proof identifier is `7b0f0b03e8c5882824a9a1ec7625a25e3130da26fc69dd645e6f88f2f00f9079e9294c891e2a183dedc02ae81561b013`. This preserves the carrier and journal bytes used at `73859012`. The circuit tests check a separate implementation fingerprint. Review changes before refreshing that fingerprint. If the relation, public inputs, transcript or encoding change incompatibly, introduce a new version, retain the old verifier for history and specify activation before use.

Mining and import use the same projection. Its 18-message limit covers the entire block across all applications. An 18-message root needs 974 bytes. A 19th would require 1,026 bytes and exceed the local Ethereum verifier's single 1,024-byte BLAKE3 chunk. The separate eight-proof budget still applies. The mixed-message test constructs synthetic legacy actions only at the projection boundary and verifies that admission rejects them.

Amount, fee, destination, recipient, tags and timing remain public and linkable to the source transaction. The input positions, note values, keys and change values stay private. The test publishes a known accounting example to check conservation.

## Submit and recover a deposit

The [wallet journal](../wallet/src/bridge_deposit_journal.rs) requires both `bridge-deposit-testnet` and `private-spend-dev-artifacts`. Use a fresh development wallet. Builds without these features reject deposits in the journal. Never put local attempts in a live wallet.

1. Call `prepare_deposit` to independently shuffle the input and output slots before encryption. Then call `prepared.reserve(&store, authority.context())`. Keep the returned private attempt ID. This reserves the inputs and binds the intended payment. If interrupted before retaining a candidate, cancel the unexposed preparation with `cancel_private_spend_preparation` before rebuilding.
2. Call `prepared.retain(&store, &authority, id)` once. The wallet proves the spend, verifies it and saves the canonical action in the encrypted journal. It is safe to drop the prepared object now.
3. Call `store.submit_local_deposit(&authority, id, send)`. The in-process callback receives only the encoded action. It returns `Ok(Some(tx_id))` on confirmed admission, `Ok(None)` on a missing reply, or an error to stop. The test adapter checks the local mempool for exact bytes before acknowledging a duplicate. There are at most three calls per submission. A wrong transaction ID stops immediately.
4. After a restart, use `local_deposit_ids` and `private_spend_attempts` to find the original attempt and check `mined_in`. Update the wallet's canonical view before resubmitting. Resume a candidate or uncertain delivery with the same ID. A submitted action may also need resending after a rollback. Acknowledgement alone never proves inclusion.
5. The wallet refuses delivery after canonical inclusion, a conflicting spend, a detached reference or expiry. After exposure the reservation survives lost replies and expiry. Do not regenerate a payment automatically or treat a timeout as a refund.

6. For a genuinely expired, unmined attempt on this isolated chain, sync an independent validator and check the destination for the deposit ID **and both tags**. If anything was paid or remains uncertain, keep the hold. After confirming nonpayment, the owner must explicitly accept that spending the released input may link it to the earlier attempt. Only then call `retire_expired_local_deposit(&authority, id, expected_tip, true)`. This is a caller attestation. The wallet cannot check Ethereum. It requires the current tip and canonical reference, unspent exclusive inputs and an expired window. It keeps the encrypted attempt, disables delivery and restores the hold on rollback. No replacement is generated.

The local callback deliberately has no URL, key or public RPC method. See [the working caller](../node/src/native/local_deposit_lifecycle.rs). The deposit ID used on Ethereum, the private wallet attempt ID and the transaction ID are distinct.

## Mine a real deposit locally

The [full-node test](../node/src/native/local_deposit_lifecycle.rs) uses the checked-in genesis and fresh temporary databases. It starts no P2P tasks, RPC servers or production services. It needs no seed list, running node or wallet. Running it twice creates two independent histories with different wallet keys.

Run from this repository with Rust 1.91.1 and the locked dependencies cached.

```bash
cargo test --release --locked --offline -p hegemon-node --features bridge-deposit-fixtures \
  --lib mined_bridge_round_trip -- --ignored --nocapture
```

1. Mine through height 120, scan the wallet and spend the 400,000,000-atom reward from block 1. Reserve its inputs, produce a real shielded deposit proof and submit it through native pending-action admission. Reject a substituted recipient. Lose the first successful response, reopen the wallet and check that retries send identical bytes. Reject an incorrect acknowledgement.
2. At block 121, lock 100,000,000 atoms and credit 2,000 atoms to the miner on top of its normal reward. Reopen the wallet and check its decrypted change totals 299,998,000. Reopen the miner's database and verify its tip and proof count.
3. A fresh node rejects two blocks with valid work. One claims a message without a debit, the other changes a byte of the real message root. The node then replays the valid chain. Compare its state to the miner's state.
4. Switch to a heavier fork without the deposit and roll the wallet back. The input becomes unspent and the original change disappears. Include the identical spend again at 129, within the reference window. Check the same deposit ID, a new message hash and the wallet's note root. On a separate empty branch, let the 12-block reference window expire and check that delivery stops without releasing the exposed input.
5. The original miner extends to 132. The other fork mined 121–129 every 30 seconds, which raised its difficulty at 130. Run both branches through the normal sync dispatcher after restart. Height 130 with work 262 loses to 132 with work 264. Height 131 with work 266 wins. Sync through 135 and compare the two stores.

The [bridge runner](https://github.com/willpiam/hegemon-ethereum-bridge/blob/milestone-4/local-settlement/hegemon-to-ethereum-relay-implementation/scripts/m4/LOCAL.md) runs that test and verifies settlement on Anvil. To export manually, set `HEGEMON_LOCAL_BRIDGE_DIR` to a fresh empty directory before running the test. Use the files only after the test succeeds.

- `original.json` contains one canonical view through 132. `replacement.json` contains the winning view through 135. Give a claimant **one** of these files and the local Anvil socket.
- Each snapshot has `schema` set to `hegemon.local-claim.v1`, the hex `genesis` hash and a `blocks` array starting at height 1. Each block contains the 724-byte hex `header` and its ordered hex `messages` array, including empty arrays. The node derives the messages from canonical actions and checks the header commitments. A second synchronized node must reproduce the winning view exactly.
- `mined.json` contains both histories plus expected heights and an ID for the regression runner. The claimant gets none of these hints. The test exports no wallet, spend witnesses, prover database or prebuilt claim. This file interface is confined to the ignored test. It changes no public RPC methods.

## Lower-level proof and store checks

Use Rust 1.91.1 and the locked workspace dependencies. Run from the repository root. The slow tests generate and verify real proofs. No credentials or running RPC server are needed.

```bash
set -eo pipefail
cargo check --locked -p hegemon-node --lib
cargo check --locked -p hegemon-node --lib --features bridge-deposit-testnet
cargo test --locked -p protocol-kernel --lib --features bridge-deposit-testnet
cargo test --release --locked -p transaction-circuit \
  --features bridge-deposit-testnet,private-spend-dev-artifacts \
  --lib bridge_deposit -- --include-ignored
cargo test --release --locked -p hegemon-node --features bridge-deposit-fixtures \
  --lib bridge_deposit -- --include-ignored --nocapture 2>&1 | tee target/deposit-test.log
```

The [store test](../node/src/native/launch_v8_verifier/bridge_deposit/tests.rs) uses the pinned development manifest, a temporary database and a synthetic reward commitment. It advances the native note store through 120 blocks to maturity. It spends 130,000,000 atoms, locks 100,000,000, pays 2,000 as the fee and decrypts 29,998,000 of change plus the zero output. It rejects a message without a debit, an altered proof, a changed recipient with a recomputed root, a fee override, a false root, duplicate spends and a nineteenth message. It reopens the store, rolls back the lock, re-includes the spend at another height and replays it in a fresh database. A simulated journal conflict must leave both input markers and the note tree untouched.

For the optional message-only Solidity check use a trusted checkout of the bridge revision linked above. In its implementation directory run `scripts/verifier.sh` once for pinned dependencies. Put Anvil, Cast and Solidity 0.8.30 on PATH. From the Hegemon root run

```bash
python3 scripts/test_bridge_deposit_anvil.py \
  ../hegemon-ethereum-bridge/hegemon-to-ethereum-relay-implementation \
  target/deposit-test.log
```

This starts a disposable local chain and deploys a message-checking probe. The script checks that the first deployment from Anvil’s default account has the exact address authorized by the spend. The probe uses its own address and the pinned source network. It checks the native deposit ID and rejects changes to the amount, recipient, source, message count and root. The input header is synthetic. Proof of work, ancestry and settlement finality remain untested here. A fresh Anvil instance can reproduce the same address and chain ID. Never treat those two values as sufficient protection for live funds.

## Before testnet activation

The isolated Anvil rehearsal enables deposits at **block 121**. The node checks the candidate height again on every branch. The deposit-only fixture store records the chain ID and activation height, rejecting a changed route on restart. The earlier fixture pins can be upgraded only for this Anvil schedule.

The dedicated bridge network started with deposits disabled. Its genesis is independent of the settlement address. Verify the Sepolia deployment and pass the six-replacement publication trial before scheduling a future activation height. Pin the verified address and proof version in that upgrade and retain the previous rules for earlier blocks.

The shared wallet testnet runs v0.12.0. These tests use a feature branch based on v0.12.3. Before any rollout, verify the exact node revision, pin a distinct rule and proof version, test historical replay and agree on an activation height with the operators. Editing an existing genesis manifest can create a different chain. Do not connect these local histories to the shared network.

The full-node lock is the canonical action, retrievable from its block. The separate deposit-only journal belongs to the lower-level store test. The wallet retains the exact authorized action for local retries. Independent review and coexistence testing with other applications remain necessary before wider use. Enforce the global 18-message ceiling across all applications and the stricter eight proof actions per block in this manifest. The sibling bridge branch has a direct reference relay and a separate development-only proof relay. The latter checks Groth16 seals over header history. Both rely on the source network enforcing the debit. Neither activates a rule on the shared testnet.
