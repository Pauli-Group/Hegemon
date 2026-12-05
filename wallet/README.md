# `wallet/`: CLI and Benchmarks

The wallet crate implements the PQ-aware CLI plus integration helpers for shielded note management. It now also includes a benchmark binary under `bench/` that exercises note creation, encryption, and nullifier derivation.

## Quickstart

```bash
cargo test -p wallet
cargo run -p wallet-bench -- --smoke
```

Use `--iterations <N>` to scale workloads or `--json` to emit structured results for dashboards.

## CLI usage

The wallet crate exposes a `wallet` binary with the following common flows:

| Command | What it does |
| --- | --- |
| `cargo run -p wallet --bin wallet -- generate --count 3 --out export.json` | Derives a fresh root secret, viewing keys, and the first three addresses, then saves them as JSON. |
| `cargo run -p wallet --bin wallet -- address --root <HEX> --index 0` | Re-derives a single address from a root secret without touching disk. |
| `cargo run -p wallet --bin wallet -- tx-craft --root <HEX> --inputs inputs.json --recipients recipients.json --ciphertext-out ledger.json --witness-out witness.json` | Crafts a transaction witness plus encrypted note ciphertexts for the provided recipients. `witness.json` is intentionally redacted and does not include `sk_spend`. |
| `cargo run -p wallet --bin wallet -- scan --ivk ivk.json --ledger ledger.json --out balances.json` | Decrypts ciphertexts with an incoming viewing key and emits the balances it recovers. |
| `cargo run -p wallet --bin wallet -- init --store ~/.synthetic/wallet.db` | Creates an encrypted wallet store from a random root secret and prompts for the passphrase on the terminal. Use `--root-hex` to import an existing secret or `--viewing-key <PATH>` for watch-only mode. |
| `cargo run -p wallet --bin wallet -- status --store ~/.synthetic/wallet.db` | Prompts for the passphrase, then prints the latest cached balances plus any pending transactions (including mined/confirmation status). |
| `cargo run -p wallet --bin wallet -- node-sync --store ~/.synthetic/wallet.db --ws-url http://127.0.0.1:9944` | Prompts for the passphrase, then performs a one-shot native node RPC sync against the node. HTTP and WebSocket endpoints are both accepted for one-shot commands. |
| `cargo run -p wallet --bin wallet -- node-daemon --store ~/.synthetic/wallet.db --ws-url ws://127.0.0.1:9944` | Prompts for the passphrase, then runs the native node sync loop continuously with subscriptions. |
| `cargo run -p wallet --bin wallet -- node-send --store ~/.synthetic/wallet.db --ws-url http://127.0.0.1:9944 --recipients recipients.json --fee 0` | Prompts for the passphrase, then builds and submits a shielded transaction via native node RPC and retains outgoing note-opening records for local accounting. HTTP and WebSocket endpoints are both accepted. |
| `cargo run -p wallet --bin wallet -- stablecoin-mint --store ~/.synthetic/wallet.db --ws-url ws://127.0.0.1:9944 --recipient <ADDR> --amount 100 --asset-id 4242 --fee 0` | Prompts for the passphrase, then mints shielded stablecoin notes via the Hegemon shielded RPC after binding to the active policy/oracle/attestation commitments. |
| `cargo run -p wallet --bin wallet -- stablecoin-burn --store ~/.synthetic/wallet.db --ws-url ws://127.0.0.1:9944 --amount 100 --asset-id 4242 --fee 0` | Prompts for the passphrase, then burns shielded stablecoin notes via the Hegemon shielded RPC, returning any change to an internal address. |
| `cargo run -p wallet --bin wallet -- payment-proof purge --store ~/.synthetic/wallet.db --tx 0x... --output 0` | Prompts for the passphrase, then purges a retained outgoing disclosure record. Proof create/verify commands are unavailable in the SmallWood-only release. |
| `cargo run -p wallet --bin wallet -- export-viewing-key --store ~/.synthetic/wallet.db --out ivk.json` | Prompts for the passphrase, then exports the `IncomingViewingKey` for a friend. They can run `wallet init --viewing-key ivk.json` to operate a watch-only daemon that detects inbound funds without exposing the root secret. |

For native node RPC commands (`node-sync`, `node-daemon`, `node-send`), pass `--ws-url`. The flag name is historical: one-shot commands such as `status`, `node-sync`, and `node-send` accept `http://` and `ws://` endpoints, while subscription-backed daemon mode still requires WebSocket. The wallet stores all secrets, tracked notes, pending transactions, and local Merkle tree cursors inside an encrypted file (Argon2 key derivation + ChaCha20-Poly1305). Every mutation writes through to disk using a temp-file + rename flow so abrupt crashes never leave a partially written store.

### Syncing and daemon workflow

Wallet sync requires a local full node or a trusted operator's full node. The wallet mirrors that node's chain and trusts it for consensus, chain selection, transaction-proof verification, and state validity. Commitment-root checks, canonical action-body decoding, body/action hashes, and reorg journal checks establish consistency among the RPC data and local mirror; coherent data and hashes from the same RPC do not independently establish a valid chain. This wallet sync path provides no generic untrusted-RPC or light-client security guarantee.

Untrusted-RPC support would require authenticated headers and chain selection together with all relevant transaction-proof, consensus, and state-transition checks. Adding a STARK verifier call alone would not supply that boundary.

The sync engine (`wallet node-sync`/`wallet node-daemon`) performs the following steps every iteration:

1. Fetch note status over native node RPC to learn the current tree depth, leaf count, and cursor.
2. Page commitments and ciphertexts over RPC to rebuild the local `state_merkle::CommitmentTree`, decrypting each ciphertext with the wallet’s incoming viewing key and recording any recovered notes.
3. Download nullifiers and the latest block height to mark locally tracked notes as spent, refresh pending transaction status (in-mempool vs. mined + confirmation count), and snapshot the latest observed block height.

The daemon repeats that loop continuously (subscriptions or polling), while `wallet node-sync` just runs it once. Watch-only stores (created via `wallet init --viewing-key`) maintain the exact same cursors and Merkle tree but skip all spending operations.

### Initiating payments

`wallet node-send` consumes a JSON document that lists recipients (address/value/asset/memo). The command selects local notes, computes fees/change, proves the transaction with the `transaction_circuit`, encrypts the note plaintexts, and submits it to the node. Pending nullifiers are cached inside the store so the daemon can mark them as mined once the node reports them in the nullifier set. The wallet retains outgoing note openings for local accounting and later purge. Use `wallet status` at any time to view balances and pending transaction confirmations.

The high-level V8 builder generates and verifies its proof locally before submission. Low-level `NodeRpcClient::submit_poseidon2_production_*` helpers only prepare and send the transport: they check source authority, canonical framing, context, and byte bounds while preserving the proof bytes. They do not replace local cryptographic verification. The node independently verifies submitted proofs against its consensus and state context before admission; local verification does not authorize a disabled proof route.

V8 input selection reserves both notes atomically in the encrypted wallet before proving. A pre-submission failure or cancellation releases only that builder's reservation. Immediately before the mutating RPC request, the reservation becomes durable submission uncertainty: a timeout or missing response does not make the inputs available again. Canonical nullifier consumption and rollback determine whether those inputs are spent. The library's explicit abandonment operation requires a tip beyond the proof's original parent and retains a tombstone, which reserves the inputs again if a reorg returns to or below that parent; there is no automatic timeout-based unlock.

Wallet format V12 adds this reservation journal and explicitly migrates V11 and supported older stores without changing keys or note/proof bytes. A writable store holds an exclusive advisory lock on a sibling `.lock` file for its lifetime; another writer receives `StoreBusy`. `wallet status --no-sync` reads an immutable disk snapshot, and ordinary `wallet status` falls back to a clearly identified unsynchronized snapshot when a daemon owns the writer. Read-only handles cannot migrate, recover reservations or mutate the store. Keep the sibling lock file in place while a writer runs; deleting it defeats coordination. Back up the encrypted wallet before upgrading, and do not reopen the upgraded V12 file with an older binary.

Opt-in `WALLET_DEBUG_PENDING` output reports counts, not raw nullifiers or transaction identifiers. Other explicit status/export operations retain their documented output; the count-only debug setting is not a general-purpose log anonymizer.

### Recovering expired private spends

Use `private-spend abandon <attempt>` to release the inputs of an unmined retained
payment. Use the same wallet and network options as for `private-spend attempts`.
The command syncs with the trusted node before checking expiry. For a payment
whose proof references block H, the synced tip must reach at least H+13. H+12 is
the last eligible inclusion parent.

The encrypted wallet keeps the original action bytes. `private-spend attempts`
shows the abandoned entry and whether it currently reserves inputs. A rollback
into the reference window restores the hold, and the wallet can still record the
original action if it appears on-chain. Use `private-spend cancel <attempt>` to
release a preparation before its action is retained.

Wallet files with an abandoned attempt require a binary that supports the
`Abandoned` status.

### Private multisig builders

The wallet library exposes proof-backed private multisig setup, approval, and final-spend builders for the current SmallWood scope: one to six hidden signer tags and threshold `1..=signer_count`. Each signer tag is the five-limb spend authorization digest derived by the transaction circuit from that signer’s spend key. The encrypted account record stores the private signer count, threshold, sorted active tags, padded six-slot policy, policy root, and policy commitment randomness; public account records expose only opaque identifiers and commitments. Setup consumes a normal spendable native funding note, pays an explicit fee, creates the initial zero-value accumulator/control note, and returns native change when it fits the two-output shape. Approval proves the approving signer note’s spend-derived tag is one active hidden policy tag and flips that hidden approved-slot bit. The builders return the same `TransactionBundle` shape used by ordinary shielded payments, so the chain still sees only nullifiers, commitments, ciphertext hashes, balance tags, and proof artifacts. Public signer lists, thresholds, signer counts, signatures, policy roots, approval counts, approved slots, and authorization packages are not transaction fields.

Accumulator/control notes use SmallWood authorization keys instead of the wallet's ordinary spend-auth key. Because generic note decryption cannot recover arbitrary `pk_auth` values, the wallet stores local accumulator openings in the encrypted store and reconciles them during sync only when the stored opening recomputes an exact chain commitment already present in the wallet commitment list synchronized from the trusted full node. Separate signer wallets exchange private account descriptors and accumulator openings off-chain through explicit private import/export APIs; those payloads are for signers only and are never submitted to the chain.

Stablecoin mint/burn commands (`wallet stablecoin-mint`, `wallet stablecoin-burn`) fetch the active `StablecoinPolicy` plus the latest oracle and attestation commitments over native node RPC, build the binding required by the circuit, and submit it through the Hegemon shielded RPC. Issuance failures surface early if the policy is inactive, the oracle commitment is stale, or the attestation is disputed.

Targeted payment-proof creation and verification are not available in this release. The prior disclosure backend is not linked by either shipped wallet binary; `payment-proof create|verify` fail closed and walletd reports the capability as disabled.

Set `--randomize-memo-order` to shuffle memo ordering prior to submission; this prevents deterministic ordering leaks when multiple memos share a bundle and should be enabled for all operators ahead of the public alpha rollout.

To share funds with a friend without handing over your root secret, run `wallet export-viewing-key` and hand them the JSON file. They can call `wallet init --viewing-key friend_ivk.json` followed by `wallet node-daemon ...` to run a watch-only wallet that detects inbound notes addressed to them.

Files such as `inputs.json`, `recipients.json`, and `ivk.json` are ordinary JSON documents; see `scripts/wallet-demo.sh` for a complete, reproducible example that creates them automatically.

### Automated demo

Run `make wallet-demo` (or `./scripts/wallet-demo.sh`) to exercise the full flow end-to-end. The script:

1. Generates a throwaway wallet and stores its secrets in `wallet-demo-artifacts/export.json`.
2. Crafts a sample transaction targeted at the first derived address.
3. Scans the produced ledger ciphertexts with the wallet’s incoming viewing key and writes a balance report to `wallet-demo-artifacts/report.json`.

Override the value or asset id via `./scripts/wallet-demo.sh --value 123 --asset 7 --out my-demo`. The script prints the report to stdout when `--out` is omitted.

## Doc Sync

- Architecture/design intent: `DESIGN.md §3.1-3.2`.
- Operational guidance/tests: `METHODS.md §Wallet`.
- API details: `docs/API_REFERENCE.md#wallet`.
- Contributor workflow + benchmarks: `docs/CONTRIBUTING.md`.

Always update these documents when command-line flags, key derivation, or benchmark behavior change.
