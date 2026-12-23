# Testnet shielded HGN deposits to local Ethereum

This is a development experiment for [bridge Milestone 4](https://github.com/willpiam/hegemon-ethereum-bridge/blob/c94e6041fee6b12e955277313a02c2420be044fa/hegemon-to-ethereum-relay-implementation/MILESTONE-4.md). The only destination encoded here is **local EVM chain 31337**. The node's public RPC, mining, peer import and production proof registry have no deposit activation. There is no token, withdrawal, refund or Sepolia deployment.

## Which network

The experimental validator requires the [public development manifest](../node/testdata/bridge-deposit/development-manifest.json) retrieved from [the Hegemon testnet](https://testnet.hegemonprotocol.com/) on 23 December 2026. It validates the manifest, recomputes its digest, chain ID and genesis hash, and checks all three against the [validator’s manifest digest](../node/src/native/launch_v8_verifier/bridge_deposit.rs) and the [route shared with the wallet](../protocol/kernel/src/bridge/bridge_deposit.rs). The fixture contains public network parameters only. All balances and block history used by the tests are local.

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

The public message uses application family bytes `BD` and a 215-byte payload. Each tag comes from one of the already-public spend nullifiers. The ID uses both sorted tags. Keep the original prepared spend and exact public carrier for retries. A newly randomized dummy can change the ID. Any eventual destination settlement must consume both tags as well as the ID.

Amount, fee, destination, recipient, tags and timing remain public and linkable to the source transaction. The input positions, note values, keys and change values stay private. The test publishes a known accounting example to check conservation.

## Reproduce locally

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

The [lifecycle test](../node/src/native/launch_v8_verifier/bridge_deposit/tests.rs) uses the pinned development manifest, a temporary database and a synthetic reward commitment. It advances the native note store through 120 blocks to maturity. It spends 130,000,000 atoms, locks 100,000,000, pays 2,000 as the fee and decrypts 29,998,000 of change plus the zero output. It rejects a message without a debit, an altered proof, a changed recipient with a recomputed root, a fee override, a false root, duplicate spends and a nineteenth message. It reopens the store, rolls back the lock, re-includes the spend at another height and replays it in a fresh database. A simulated journal conflict must leave both input markers and the note tree untouched.

For the optional Solidity check use a trusted checkout of the bridge revision linked above. In its implementation directory run `scripts/verifier.sh` once for pinned dependencies. Put Anvil, Cast and Solidity 0.8.30 on PATH. From the Hegemon root run

```bash
python3 scripts/test_bridge_deposit_anvil.py \
  ../hegemon-ethereum-bridge/hegemon-to-ethereum-relay-implementation \
  target/deposit-test.log
```

This starts a disposable local chain and deploys a message-checking probe. The script checks that the first deployment from Anvil’s default account has the exact address authorized by the spend. The probe uses its own address and the pinned source network. It checks the native deposit ID and rejects changes to the amount, recipient, source, message count and root. The input header is synthetic. Proof of work, ancestry and settlement finality remain untested here. A fresh Anvil instance can reproduce the same address and chain ID. Never treat those two values as sufficient protection for live funds.

## Before testnet activation

The public RPC does not identify the exact running binary. Confirm its revision with the operator, repeat the identity checks and agree on a future activation height with all validators. Existing blocks must still replay under their original rules. Editing the current genesis manifest can create a new chain.

The local harness accepts deposit-only blocks. Finish mixed block planning, replay and restart, including miner accounting, the global lock journal, wallet reservations and sync, RPC and block publication. Pin the route and proof version in authenticated source rules. Enforce at most 18 messages across all applications and respect tighter native proof limits. The test manifest currently allows eight proof actions per block. Replace the probe with the actual local settlement contract and pin the reviewed deployment before authorizing a payment. It must authenticate the header through a relay and prevent repeated claims.
