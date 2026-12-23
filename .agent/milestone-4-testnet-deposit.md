# Authorize a shielded deposit for a local Ethereum devnet

## Purpose / Big Picture

A holder of ordinary shielded HGN should be able to lock 100,000,000 test atoms and receive private change. A node must derive one public message paying the named local Ethereum account only after checking a real spend proof. The miner earns the fee alone. This is a one-way test with no withdrawal. Production networks and Sepolia must remain unavailable.

## Progress

- [x] 2026-12-23. Selected v0.12.3 (da3923ea), inspected the existing private spend, action routing and message roots.
- [ ] Implement an opt-in testnet message encoder and a separate spend proof that commits to the payout.
- [ ] Exercise native action validation with genuine spend data, duplicate and forged inputs, replay and rollback.
- [ ] Confirm the running testnet identity and prepare a coordinated activation. Leave the public release registry unchanged.

## Surprises & Discoveries

The default branch predates v0.12.0. The published testnet configuration in this checkout describes the old 0.11 chain. Neither identifies a new private testnet. Hegemon also pins the ordinary proof identity to source bytes including the transaction library root and Cargo.lock. Check the digest against config/mainnet/0.12/smzl.pins.json.

## Decision Log

Use the dedicated bridge-deposit-testnet feature. Keep the launch registry and ordinary spend untouched. A nullifier is the public marker that prevents a private note from being spent twice. Derive the two tags from the existing nullifiers. Pin a nonzero settlement address and local EVM chain 31337. Treat the chain ID, genesis and contract as trusted network data. No claimant can choose these. Use only disposable test data while activation is unconfigured.

## Outcomes & Retrospective

The next proof of progress is a successful local round trip and rejection when the debit or payment changes. No release or deployment is implied.

## Context and Orientation

The public spend in protocol/shielded-pool/src/private_spend_transport.rs carries the Merkle root (a digest of all notes), two nullifiers, two change commitments, ciphertext commitments and the fee. The spend relation in circuits/transaction/src/private_spend/circuit.rs verifies ownership and conservation of value with hidden inputs. protocol/kernel/src/bridge.rs computes the 48-byte block message root. The legacy outbound action has no debit and stays disabled.

## Plan of Work

Derive the payout identifier and intent from the fixed source network, two nullifiers, destination, amount and recipient. Bind the intent and locked amount into a separate proof transcript. Use the existing checked balance equation with a debit equal to the fee plus locked amount. Restrict the proof itself to ordinary inputs. Verify the canonical reference, spent markers and all proof bytes before exposing the lock and message. Keep the real fee in the public transition. Run negative tests for every boundary before considering block import and a network activation.

## Concrete Steps

From the repository root use Rust 1.91.1. Run cargo test --locked -p protocol-kernel --features bridge-deposit-testnet bridge_deposit, then cargo test --locked -p transaction-circuit --features bridge-deposit-testnet,private-spend-dev-artifacts --lib bridge_deposit. Run the native node tests below after adding the action. Use temporary in-memory fixtures, never an operator wallet.

## Validation and Acceptance

A successful proof spends more than the locked amount, returns positive change and binds the recipient. The verifier must reject malformed addresses, unknown networks, reused nullifiers, altered amounts, altered recipients and invalid proofs before any effects. The default build must accept the published mainnet proof identity and refuse the new route.

## Idempotence and Recovery

Local tests may run repeatedly. Discard the test state after each run. Activation requires an exact testnet identity and a coordinated rule change. No existing database, process or network manifest is edited by these steps.

## Artifacts and Notes

Do not publish witness secrets. Public fixtures can include message bytes, hashes and claimed values. Generated proof data belongs in temporary storage.

## Interfaces and Dependencies

Use the existing BLAKE3 message framing, the existing Smallwood proof engine, the kernel BridgeMessageV1 and the node's native shielded pool. No additional cryptographic dependencies are required.

Initial plan recorded on 2026-12-23 to keep candidate validation separate from network activation.
