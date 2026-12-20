# `wallet/`: CLI and Benchmarks

The wallet crate implements the PQ-aware CLI plus integration helpers for shielded note management. It now also includes a benchmark binary under `bench/` that exercises note creation, encryption, and nullifier derivation.

## Quickstart

```bash
cargo test -p wallet
cargo run -p wallet-bench -- --smoke
```

Use `--iterations <N>` to scale workloads or `--json` to emit structured results for dashboards.

## Receiving and mining

In v0.12 use only the canonical **v5** address for both payments and miner payouts. Version 5 identifies the address format. V8 identifies its full authorization commitment. The suite is 7. The 1,663-byte payload includes the 24-byte authorization extension and the 1,568-byte ML-KEM public key. Its lowercase Bech32m form starts with `shca1` and contains **2,672 characters**. Keep it on one line. Verify the complete string using the product decoder and compare it with the intended recipient. A matching length and prefix alone cannot validate it.

A full wallet controls the authorization material. A watch-only wallet can use its viewing material for supported scans, but cannot issue a receive or payout address. Never substitute viewing-key output, a status placeholder or an older address. Obtain a new v5 destination from the full wallet. Preserve existing encrypted records and issued indices.

On the wallet host, set `WALLET_STORE` to the existing **full** store. This offline command registers index zero before returning its public address. Enter the passphrase at the prompt.

```bash
./target/release/private-spend --wallet "${WALLET_STORE:?existing full wallet required}" bootstrap-address --index 0
```

Share only the JSON `address` value. The same index returns the same destination. For a new destination, choose a fresh index with `bootstrap-address --index N` or use the network-bound `private-spend` command `address` without an index to allocate the next one. Back up the updated encrypted store. Standalone derivation does not register an index in a wallet. For mining use the public address or a supported full-wallet payout schedule as described in the [miner quickstart](../runbooks/miner_wallet_quickstart.md).

## CLI usage

The wallet crate exposes a `wallet` binary with the following common flows:

| Command | What it does |
| --- | --- |
| `cargo run -p wallet --bin wallet -- generate --count 3 --out export.json` | Derives a fresh root secret, viewing keys, and the first three v5 addresses, then saves them as JSON. |
| `cargo run -p wallet --bin wallet -- address --root <HEX> --index 0` | Derives one v5 address without registering it. Use only isolated test inputs here because command-line arguments can expose secrets. |
| `cargo run -p wallet --bin wallet -- tx-craft --root <HEX> --inputs inputs.json --recipients recipients.json --ciphertext-out ledger.json --witness-out witness.json` | Crafts a transaction witness plus encrypted note ciphertexts for the provided recipients. `witness.json` is intentionally redacted and does not include `sk_spend`. |
| `cargo run -p wallet --bin wallet -- scan --ivk ivk.json --ledger ledger.json --out balances.json` | Decrypts ciphertexts with an incoming viewing key and emits the balances it recovers. |
| `cargo run -p wallet --bin wallet -- init --store ~/.synthetic/wallet.db` | Creates an encrypted wallet and prompts for its passphrase. A viewing-key import cannot issue v5 addresses. |
| `cargo run -p wallet --bin wallet -- status --store ~/.synthetic/wallet.db` | Prompts for the passphrase, then prints the latest cached balances plus any pending transactions (including mined/confirmation status). |
| `cargo run -p wallet --bin wallet -- node-sync --store ~/.synthetic/wallet.db --ws-url http://127.0.0.1:9944` | Prompts for the passphrase, then performs a one-shot native node RPC sync against the node. HTTP and WebSocket endpoints are both accepted for one-shot commands. |
| `cargo run -p wallet --bin wallet -- node-daemon --store ~/.synthetic/wallet.db --ws-url ws://127.0.0.1:9944` | Prompts for the passphrase, then runs the native node sync loop continuously with subscriptions. |
| `cargo run -p wallet --bin wallet -- node-send --store ~/.synthetic/wallet.db --ws-url http://127.0.0.1:9944 --recipients recipients.json --fee 0` | Prompts for the passphrase, then builds and submits a shielded transaction via native node RPC and retains outgoing note-opening records for local accounting. HTTP and WebSocket endpoints are both accepted. |
| `cargo run -p wallet --bin wallet -- stablecoin-mint --store ~/.synthetic/wallet.db --ws-url ws://127.0.0.1:9944 --recipient <ADDR> --amount 100 --asset-id 4242 --fee 0` | Prompts for the passphrase, then mints shielded stablecoin notes via the Hegemon shielded RPC after binding to the active policy/oracle/attestation commitments. |
| `cargo run -p wallet --bin wallet -- stablecoin-burn --store ~/.synthetic/wallet.db --ws-url ws://127.0.0.1:9944 --amount 100 --asset-id 4242 --fee 0` | Prompts for the passphrase, then burns shielded stablecoin notes via the Hegemon shielded RPC, returning any change to an internal address. |
| `cargo run -p wallet --bin wallet -- payment-proof purge --store ~/.synthetic/wallet.db --tx 0x... --output 0` | Prompts for the passphrase, then purges a retained outgoing disclosure record. Proof create/verify commands are unavailable in the SmallWood-only release. |
| `cargo run -p wallet --bin wallet -- export-viewing-key --store ~/.synthetic/wallet.db --out ivk.json` | Exports sensitive incoming viewing material. Keep it private. A viewing key cannot issue an address. |

For native node RPC commands (`node-sync`, `node-daemon`, `node-send`), pass `--ws-url`. The flag name is historical: one-shot commands such as `status`, `node-sync`, and `node-send` accept `http://` and `ws://` endpoints, while subscription-backed daemon mode still requires WebSocket. The wallet stores all secrets, tracked notes, pending transactions, and local Merkle tree cursors inside an encrypted file (Argon2 key derivation + ChaCha20-Poly1305). Every mutation writes through to disk using a temp-file + rename flow so abrupt crashes never leave a partially written store.

### Syncing and daemon workflow

Wallet sync requires a local full node or a trusted operator's full node. The wallet mirrors that node's chain and trusts it for consensus, chain selection, transaction-proof verification, and state validity. Commitment-root checks, canonical action-body decoding, body/action hashes, and reorg journal checks establish consistency among the RPC data and local mirror; coherent data and hashes from the same RPC do not independently establish a valid chain. This wallet sync path provides no generic untrusted-RPC or light-client security guarantee.

Untrusted-RPC support would require authenticated headers and chain selection together with all relevant transaction-proof, consensus, and state-transition checks. Adding a STARK verifier call alone would not supply that boundary.

The sync engine (`wallet node-sync`/`wallet node-daemon`) performs the following steps every iteration:

1. Fetch note status over native node RPC to learn the current tree depth, leaf count, and cursor.
2. Page commitments and ciphertexts over RPC to rebuild the local `state_merkle::CommitmentTree`, decrypting each ciphertext with the wallet’s incoming viewing key and recording any recovered notes.
3. Download nullifiers and the latest block height to mark locally tracked notes as spent, refresh pending transaction status (in-mempool vs. mined + confirmation count), and snapshot the latest observed block height.

The daemon repeats that loop continuously (subscriptions or polling), while `wallet node-sync` runs it once. Address issuance and spending are unavailable in watch-only mode.

### PrivateSpend balance and incoming payments

`wallet status` shows the synced block, available and reserved HGN, immature
rewards, and separate conditional and treasury amounts. It reports the same
saved native inventory as `private-spend status` at the same tip. Legacy
balances appear separately. `wallet status --no-sync` reads the saved
snapshot. A watch-only or uninitialized wallet cannot establish the full
balance.

`wallet node-sync` reports native and legacy changes separately. A zero
count means that pass found no new changes in that category. Check the
balance with `wallet status` and compare the synced height with the expected
payment block. A missing payment still needs a local check of the address
and registered index. Keep the original encrypted wallet and backups.

### Expired local PrivateSpend payments

This procedure requires a build that lists `abandon-expired` in
`private-spend --help`. The original v0.12.0 binary lacks this command.
For future payments, build and submit one `ordinary` payment at a time.
A payment built against block R can be included through R+13. Once the node
has processed that block, its next block is too late.

Use only the single current full wallet and a trusted, connected, fully
synced node. Close other wallet processes and back up the encrypted wallet
offline. **Stop if any copy may have exported the action or sent it to a
node.** A local journal cannot account for other copies. Preserve unresolved
attempts and reconcile them before making another payment. Never export a
stale candidate, retry an uncertain submission or restore a backup to clear
reservations.

Keep the same `--wallet`, `--manifest`, `--genesis` and `--rpc` options
before each subcommand. For example, with those paths and hashes already
set in your shell, review the local attempt IDs first.

```sh
private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" status
```

Select only your own unmined ordinary payments marked `Candidate mined=None`
whose `last_possible_inclusion` is at or below the synced height.
Use the 64-hex attempt IDs printed by `attempts` or `status`. In this example
`ID1` and `ID2` hold two such IDs. Supply one or more explicitly.

```sh
private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" abandon-expired "$ID1" "$ID2"
private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" status
```

The wallet checks every ID before releasing any reservation. It sends no
payment. Success writes wallet format **V21**, which older tools cannot open.
Back up the updated wallet and keep older copies offline. Check for
`Abandoned`, `reservation_active=false` and the expected available balance.
If a write reports an I/O error, reopen the same wallet and inspect `status`
before doing anything else. A chain rollback can reactivate a hold. The
wallet keeps the original action in its encrypted history and permanently
blocks its export and submission. `cancel` remains limited to `Prepared`.

### Initiating payments

`wallet node-send` consumes a JSON document that lists recipients (address/value/asset/memo). The command selects local notes, computes fees/change, proves the transaction with the `transaction_circuit`, encrypts the note plaintexts, and submits it to the node. Pending nullifiers are cached inside the store so the daemon can mark them as mined once the node reports them in the nullifier set. The wallet retains outgoing note openings for local accounting and later purge. Use `wallet status` at any time to view balances and pending transaction confirmations.

The high-level V8 builder generates and verifies its proof locally before submission. Low-level `NodeRpcClient::submit_poseidon2_production_*` helpers only prepare and send the transport: they check source authority, canonical framing, context, and byte bounds while preserving the proof bytes. They do not replace local cryptographic verification. The node independently verifies submitted proofs against its consensus and state context before admission; local verification does not authorize a disabled proof route.

V8 input selection reserves both notes atomically in the encrypted wallet before proving. A pre-submission failure or cancellation releases only that builder's reservation. Immediately before the mutating RPC request, the reservation becomes durable submission uncertainty: a timeout or missing response does not make the inputs available again. Canonical nullifier consumption and rollback determine whether those inputs are spent. The library's explicit abandonment operation requires a tip beyond the proof's original parent and retains a tombstone, which reserves the inputs again if a reorg returns to or below that parent; there is no automatic timeout-based unlock.

Wallet format V12 adds this reservation journal and explicitly migrates V11 and supported older stores without changing keys or note/proof bytes. A writable store holds an exclusive advisory lock on a sibling `.lock` file for its lifetime; another writer receives `StoreBusy`. `wallet status --no-sync` reads an immutable disk snapshot, and ordinary `wallet status` falls back to a clearly identified unsynchronized snapshot when a daemon owns the writer. Read-only handles cannot migrate, recover reservations or mutate the store. Keep the sibling lock file in place while a writer runs; deleting it defeats coordination. Back up the encrypted wallet before upgrading, and do not reopen the upgraded V12 file with an older binary.

Opt-in `WALLET_DEBUG_PENDING` output reports counts, not raw nullifiers or transaction identifiers. Other explicit status/export operations retain their documented output; the count-only debug setting is not a general-purpose log anonymizer.

### Historical private multisig builders

The retained legacy SmallWood builders use five-limb signer tags for one to six hidden signers and threshold `1..=signer_count`. These tags are secret-bearing: the first limb is the signer's old nullifier PRF key. Anyone holding a tag who also knows a legacy note's randomness and tree position can calculate its nullifier and identify its spend. Tags derived from the same personal spend key can therefore expose ordinary legacy spending as well as multisig activity. They do not grant spending authority.

`WalletStore::local_multisig_signer_tag` and walletd `multisig.localSignerTag` now refuse export. Walletd `multisig.accountExportPrivate` also refuses export because descriptors saved before this gate can contain those tags, including tags in stored approvals. There is no opt-in switch. Previously shared tags cannot be made secret again by upgrading. Historical private descriptor import, public account listing, encrypted backup and recovery remain available; imported private records must still be treated as sensitive local wallet data. The low-level legacy circuit helper and stored encoding are retained for historical compatibility and are not safe public signer identifiers.

The current `treasury-v8`/Common PrivateSpend workflow uses full seven-word authorization hashes and computes ordinary nullifiers from secret key words rather than the public signer hash. Use that workflow for current treasury signers; its policy key is separate from a signer's personal spend key. No tag, key, proof or consensus format is converted by the export gate.

Historical accumulator/control notes use SmallWood authorization keys instead of the wallet's ordinary spend-auth key. The encrypted store retains their local openings and reconciles them during sync only when an opening recomputes an exact commitment already synchronized from the trusted full node. Opening import/export remains available and does not include signer tags. These local recovery payloads are never submitted to the chain.

Stablecoin mint/burn commands (`wallet stablecoin-mint`, `wallet stablecoin-burn`) fetch the active `StablecoinPolicy` plus the latest oracle and attestation commitments over native node RPC, build the binding required by the circuit, and submit it through the Hegemon shielded RPC. Issuance failures surface early if the policy is inactive, the oracle commitment is stale, or the attestation is disputed.

Targeted payment-proof creation and verification are not available in this release. The prior disclosure backend is not linked by either shipped wallet binary; `payment-proof create|verify` fail closed and walletd reports the capability as disabled.

Set `--randomize-memo-order` to shuffle memo ordering prior to submission; this prevents deterministic ordering leaks when multiple memos share a bundle and should be enabled for all operators ahead of the public alpha rollout.

To receive a payment, share only a registered public v5 address. A viewing key discloses private history and is unnecessary for payments.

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
