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

### Restoring private change in v0.12.3

Keep the newest encrypted wallet and every older backup. If a payment was in flight, reconcile it with the original wallet before spending. Recovering keys into a fresh file clears the local attempt history, reservations and handoffs. Never replace the source with the recovered file just because the scan finished.

For an ordinary full wallet, choose a new destination path. The following commands prompt privately. Use the approved mainnet manifest, genesis and trusted local RPC when synchronizing.

    private-spend --wallet "$NEW" bootstrap-recover --source "$BACKUP"
    private-spend --wallet "$NEW" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" status

The first command preserves the known address registry and adds a search of the next 20 address indices by default. The inclusive bounds are returned as `restore_search`. Trial decryption happens locally. Only a verified discovery advances the allocation cursor. The interval stays in the recovered encrypted wallet so restart and reorg replay cover it. A zero balance only covers indices actually checked. Skipped indices, failed payment builds and explicit address jumps can create larger gaps.

To adjust the search size, pass `--lookahead N` to `bootstrap-recover` with 0 through 1,024. Zero adds no new trial indices. Recovering a backup of a previous restore preserves its saved coverage, even if discovery advanced the cursor past a gap. For example, finding change at index 3 first must still allow a later payment at index 2. The window stays fixed during each scan. A payment beyond its end requires a wider search. For known sparse gaps, use the following optional command on the new destination **before its first network scan**.

    private-spend --wallet "$NEW" recovery-range --start 50 --end 80

Unlike lookahead, this explicitly registers and reserves every index from 50 through 80. Repeat for additional ranges of up to 1,024 indices each. Additional indices increase decryption work. To widen a finished scan, start again from the backup into another fresh destination. The saved chain journal does not retain every historical ciphertext.

A new timestamped attempt, a nonempty restore search or a connected wallet birthday writes encrypted format V22. Upgrade all readers of the same file first. Older readers cannot open V22. Existing V20 and V21 files remain readable and old attempts have an unknown creation time.

#### Interrupted private-spend recovery

Ordinary `private-spend` sync and restore scan every block and keep the
writer lock, but no longer rewrite the entire encrypted journal after every
historical block. A complete checked prefix is saved after at least 32 blocks,
or one 256th of the last saved height when that is larger. The final target's
height and hash are rechecked before saving the remaining prefix and returning
success. Progress output can be ahead of the last durable checkpoint. Resume
an interrupted operation on the same encrypted file; at most one checkpoint
interval of checked history is lost, and a detached checkpoint is rolled back
to the canonical common ancestor before continuing. All recovered notes,
address discoveries and reconciled reservations are saved together. New
payment preparation and submission still require the synced, durable store;
the private-spend replay handle cannot issue addresses or submit actions.

No wallet format, node RPC, network identity or consensus rule changes. This
optimization applies to the exclusive private-spend CLI recovery and send
paths, including the operator app using that CLI. The shared legacy
`wallet node-sync` / walletd mirror still writes its native blocks
individually. In-memory journal costs and actual recovery time still need
large-history benchmarks.

### Ordinary transfers to a solo payout schedule

Use the [French Linux instructions](RECUPERATION_SOLO_FR.txt) or the commands below. Close other writers. Use a disposable copy of the latest encrypted full wallet and its original schedule file. Keep both the original and backups private. The local node must be trusted, synchronized, and on the verified chain. Run `status` on the copy first. Use a numeric loopback HTTP endpoint with a port. The schedule height is the absolute address selector. The inclusive scan start is the earliest possible payment block and defaults to 1. A scan starting later cannot find earlier payments.

    private-spend --wallet "$COPY" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" --json status
    private-spend --wallet "$COPY" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" --json solo-recover --schedule "$SCHEDULE" --height 4096 --from-height 676
    private-spend --wallet "$COPY" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" --json solo-recover --schedule "$SCHEDULE" --height 4096 --from-height 676 --save-to "$NEW"
    private-spend --wallet "$NEW" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" --json status

Stop after preview to check `destination_verified`, the tip and each match locally. Inspect the creation height, position, commitment, asset, atoms, spent and reserved fields. Matching spent or reserved notes are not available funds. A save repeats verification and requires a match, an unchanged source and a fresh path. If the node advanced between commands, sync the copy and preview again. The resulting V23 copy continues to recognize the one selected child on later blocks and reorgs. Existing root funds, issuance and pending reservations are preserved. Older readers cannot open V23. Never use two copies for spending. An older backup cannot restore pending activity recorded only in a more recent store. Reconcile first.

### Send HGN with one unlock

Use the native v0.12.3 `hegemon-node` on a trusted wallet host. Configure
its normal startup command once. Replace `--rpc-methods safe` with
`--wallet-rpc` and keep the existing mainnet data, manifest, peer and port
settings. Apply this at the upgrade restart, before building a payment.
Leave the node running for subsequent payments. Keep read-only relays in
Safe mode. The isolated `launch-smzl` command stays read-only.

The new flag enables the existing public-submit policy on 127.0.0.1 only.
It allows local processes to submit signed actions. Keep the host trusted
and do not forward this port. No CORS, external RPC or administration is
enabled. Omit `--rpc-external`, `--rpc-cors` and `--rpc-methods`. The local
budget defaults to 6,000 requests and six submission attempts per minute
per client IP, with one submission worker. Explicit lower limits still
apply. An existing compatible loopback public-submit node can also serve
the wallet. The wallet never changes a running node's policy.

Use one current full wallet and back up its encrypted file. Set `WALLET`
to that file, `MANIFEST` and `GENESIS` to the verified release values, and
`RPC` to your local HTTP endpoint. Verify the entire canonical v5 recipient
address independently before using it. The abbreviated terminal preview is
only a reminder. This example authorizes a real payment of 2 HGN with a
2,000-atom fee, a total debit of 2.00002000 HGN.

    private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" send --recipient "$RECIPIENT" --amount-hgn 2 --fee 2000 --wait-seconds 180

The command checks the chain, submission method and connected tip before
asking for a passphrase. **Unlocking authorizes submission.** The wallet
syncs, chooses the smallest sufficient ordinary HGN note or a pair with
the least change, proves locally, syncs again and submits once. To choose
the notes yourself use `--inputs POSITION [POSITION]`. The fee is always
in atoms. Use either `--amount-hgn` with up to eight decimal places or
`--amount` in atoms. If more than two notes would be needed, stop and
review the available notes. No automatic consolidation occurs.

Omit `--wait-seconds` to return after acknowledgement. A wait of 1 through
600 seconds keeps the wallet unlocked and exclusively open to check for a
matching inclusion. A timeout, interrupted wait or check failure can still
mean the payment succeeded. A reorg may remove an inclusion. Acknowledge
and store the transaction ID locally. Back up the updated encrypted wallet
to preserve change and payment history.

**Do not repeat a send after an error or lost output.** Use the same wallet
and `status` to reconcile the local attempt. A payment already pending
before sync also stops this invocation, even if sync finds its receipt.
Read the resulting status before deciding to make a new payment. These
checks cannot deduplicate an intentional second command after reconciliation
or detect sends made on a different copy. A failed local proof or a change
of branch or method before retention can leave a `Prepared` reservation.
Check the ID and sole active copy before using `cancel ID` for that state
only. Follow the separate procedures below for expired local candidates
or historical Safe refusals. Keep uncertain or submitted attempts reserved.

### Driving private-spend from an app

For immediate offline creation, use `bootstrap-new`. Connected `new` observes the trusted node's tip before generating keys. Only the fresh creation handle can skip recipient decryption through that block. All paths still reconstruct and check canonical history. The initial scan keeps its progress in memory until the exact creation block is verified. A replacement branch triggers a full ownership scan. If setup is interrupted, keep the new file and run `status` to resume from the last durable block. Restarts and rollbacks scan ownership normally. The desktop and daemon display native inventory separately from the legacy send path.

Use a private child-process pipe for the optional `--passphrase-stdin` flag, with one nonempty UTF-8 line per prompt. End each line with LF or CRLF, close the pipe, and use at most 4,096 bytes per line. The CLI rejects terminal input, embedded CR or NUL, truncation and extra lines in pipe mode. Keep secrets out of arguments, environment, shell history and logs.

| Commands supporting the app flags | Input lines in order |
| --- | --- |
| `bootstrap-new` | New passphrase, confirmation |
| `bootstrap-recover` | Source passphrase, new passphrase, confirmation |
| `solo-recover` | Source only for preview, source then new and confirmation for `--save-to` |
| `bootstrap-address`, `recovery-range`, `new`, `sync`, `status`, `notes`, `attempts`, `address`, `send`, `ordinary`, `submit` | Wallet passphrase |

Opt into `--json` independently. A child process can invoke the following command and write its passphrase through the private pipe.

    private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" --passphrase-stdin --json status

Parse one stdout object with `schema` equal to `hegemon.private-spend.v1`. Success has `ok=true` and `result`. Failure exits nonzero with `ok=false` and `error.code` plus a nullable `error.attempt_id`. Progress and warnings go to stderr. Treat any interrupted or unreadable response as incomplete. Existing human commands and offline bootstrap output without these flags remain supported.

The status result includes `synced_height`, `synced_hash`, `balance`, unspent `notes` and `attempts`. Check `balance.available` before using `balance.ordinary_available.atoms`, a decimal string with 100,000,000 atoms per HGN. Compare the reported height and hash to the intended node. Other balances include reservations, immature rewards, conditional and treasury funds. Commitments are 112 hex digits in wire order. Local `attempt_id` values have 64 hex digits and must stay private. The public `tx_id` has 96 hex digits when known. `created_at_ms` uses local Unix milliseconds or null. `mined_in` records inclusion height and hash separately.

For `send`, obtain explicit user approval for the full destination, amount
and fee before invoking the CLI. The app supplies one passphrase. Success
returns `status=Submitted`, `attempt_id` and `tx_id`. With a wait, also check
`wait_status` (`included`, `timeout` or `check_failed`) and nullable `mined_in`.
`submission_unavailable` can occur before unlock or during a later recheck.
`pending_attempt` identifies a previous reservation. Keep local IDs private.
On every failure inspect the original wallet. Never automatically replay
a send, even when the process wrote no output.

`ordinary` prepares the candidate locally. Obtain user approval of the intended payment before `submit`. Submission acceptance alone cannot establish inclusion. After a timeout or `submission_uncertain`, keep the existing reservation, inspect the same attempt and synchronize again. Never automatically prepare another payment. A reorganization may remove an inclusion.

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

### One old payment refused by Safe RPC

Use this procedure only for an expired ordinary HGN payment from before
the new submission guard. A v0.12.2 wallet can record `SubmissionUncertain`
before its first request. A genuine native Safe-policy refusal stops that
request before validation, staging or relay. The same journal status can
also mean an export, an interrupted request, a retry or a detached receipt.

**Stop unless you can establish every point below from original records.**
The file you provide is your own local attestation. The wallet cannot
authenticate your history, infer the hidden operation or discover other
copies. A matching error string alone proves none of these facts.

1. You control the current full wallet and have accounted for every copy,
   including devices, backups and automated clients. Close other writers,
   keep backups offline and back up this encrypted file before starting.
   Never use a stale backup to clear a hold.
2. This exact local attempt was an ordinary payment in `Candidate` state.
   It made exactly one direct request to your trusted native Safe node.
   You correlated that call and the complete original refusal to this ID.
   Confirm code `-32602`, method `hegemon_submitAction` and the exact
   message below, without extra error data. Never infer the old policy from
   today's settings or send another request to reconstruct evidence.
3. No copy ever exported, retried, acknowledged, relayed or mined that
   payment. Exclude timeouts, proxies, alternate endpoints, incomplete
   logs, mixed replies, policy/HTLC actions and handoffs. If any part
   is unclear, keep the hold and reconcile the original payment. Do
   not build a replacement.

**If only the formatted CLI error survives**, v0.12.2 uses jsonrpsee
0.24.11. Its `ErrorObject` displays code `-32602` as `InvalidParams`.
A complete, authentic diagnostic showing that code, the exact message
below and `data: None` can support the record if you can also verify
all three points above. Record the code as the integer `-32602` and
transcribe the exact message. The file is a summary you attest to.
It does not take a raw JSON-RPC envelope, CLI text, request ID or
`data` field. Do not invent them. The display cannot establish what the
raw envelope looked like. A paraphrase, cropped error, generic
`InvalidParams` or unverifiable endpoint is insufficient. If you cannot
establish the prior facts, stop before running even the check.

Use a trusted connected node on the intended chain. Run `status` as
above. Check `SubmissionUncertain mined=None`, the local 64-hex ID and
reference parent height R. Wait for the wallet to process R+13 on the
same canonical branch. That block can still include the payment. The
next block cannot. Expiry alone never releases it.

Prepare a private JSON file outside the repository, readable only by you.
Replace the placeholders, use the actual integer R in place of 120 and
change each `false` to `true` only after independently verifying it.
Exclude keys, passphrases, raw requests, action bytes and full logs.
The original error describes the node's policy. Do not change RPC
permissions for this procedure.

```json
{
  "attempt_id": "<lowercase 64-hex local ID without 0x>",
  "genesis_hash": "<verified 64-hex genesis hash>",
  "reference_parent_height": 120,
  "method": "hegemon_submitAction",
  "error": {
    "code": -32602,
    "message": "unsafe RPC method hegemon_submitAction is disabled; use --rpc-methods=unsafe only on a trusted local control plane"
  },
  "verified_single_direct_safe_refusal_from_candidate": false,
  "verified_ordinary_payment": false,
  "verified_sole_active_wallet_and_no_other_exposure": false
}
```

Set `ID` to the local ID and `RECORD` to the file path. Use the release
manifest and verified genesis. The command is interactive and accepts
one ID. **Preview opens a writable wallet.** It may create the lock file
and persist normal startup cleanup. Both modes initialize the pinned
chain state and rewrite the encrypted wallet even if already at the tip.
Sync can roll back or apply blocks and update notes, receipts and holds.
These writes can survive a failed eligibility check. Only the proposed
retirement is discarded in preview. Expect `check_only=true` and check
the resulting status. Stop on any discrepancy.

    private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" recover-disabled-submit "$ID" --evidence "$RECORD"

Only after a successful check and another review of the original records,
apply the same decision and verify the resulting status.

    private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" recover-disabled-submit "$ID" --evidence "$RECORD" --apply
    private-spend --wallet "$WALLET" --manifest "$MANIFEST" --genesis "$GENESIS" --rpc "$RPC" status

Expect `Abandoned`, no receipt, `reservation_active=false` and the correct
available balance. Back up the upgraded encrypted wallet. Older readers
may refuse it. Reopen the same file after an interrupted write or I/O
error and inspect status before any retry. The original action remains
in history and cannot be exported or submitted. A rollback can revive
its hold and block a replacement. If a receipt appears, stop and
reconcile. A detached receipt keeps the hold even after another expiry.

For new payments, `submit` checks the advertised methods and tip before
retrieving bytes. Failure there leaves a local candidate available for
the existing candidate procedure. A failure after handoff, including
another Safe refusal, stays uncertain and cannot use this legacy route.
Neither recovery command sends a payment.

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
