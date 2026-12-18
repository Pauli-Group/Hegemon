# API Reference Overview

This reference summarizes the public APIs of the monorepo components and points to the authoritative source files. It complements `DESIGN.md §1-3` (architecture) and `METHODS.md §APIs`. Update all three when signatures or invariants change.

## `crypto/` (Rust crate `synthetic-crypto`)

- `ml_dsa` module
  - `Keypair::generate(seed: &[u8; 48]) -> Keypair`
  - `Keypair::sign(&self, msg: &[u8]) -> Signature`
  - `VerifyKey::verify(&self, msg: &[u8], sig: &Signature) -> Result<()>`
  - Security margin: ML-DSA-65 (Dilithium 3) sized keys (pk 1952 B, expanded compatibility sk 4032 B, sig 3309 B).
- `ml_kem` module
  - `Keypair::encapsulate(&self, rng_seed: &[u8; 32]) -> (Ciphertext, SharedSecret)`
  - `SecretKey::decapsulate(&self, ct: &Ciphertext) -> SharedSecret`
  - Security margin: ML-KEM-1024; shared secrets truncated to 32 bytes.
- `hashes` module
  - `commit_note(message: &[u8], randomness: &[u8]) -> [u8; 48]` (BLAKE3-384 by default) and `commit_note_with(.., CommitmentHash::Sha3)` for SHA3-384 commitments.
  - `sha3_256`, `blake3_256`, `blake3_384`, and Poseidon-style field hashing helpers. `commit_note_with` uses SHA3-384 when requested. BLAKE3-384 is the default digest for commitments/nullifiers, while BLAKE3-256 remains the default for PQ address tagging and other 32-byte identifiers.
  - `derive_nullifier(nk: &[u8; 32], position: u64, rho: &[u8; 32]) -> [u8; 48]` and `derive_prf_key` use the same domain tags.
  - Domain separation constants `b"c"`, `b"nk"`, `b"nf"` are enforced to avoid cross-protocol collisions.

## `circuits/`

- `transaction-circuit` exposes `proof::prove(witness, proving_key) -> TransactionProof` and `proof::verify(proof, verifying_key) -> VerificationReport` on the SmallWood-only production path. Production verification rejects retired backend identifiers, missing proof bytes, and malformed public inputs; commitment/nullifier encodings are 48-byte values with six canonical limbs (validated via `hashing_pq::is_canonical_bytes48`). `proof::expected_balance_tag_from_verifier_inputs` reconstructs the canonical balance commitment from the exact compact verifier inputs used by native `tx_leaf` verification.
- No disclosure-proof backend ships; wallet payment-proof creation and verification remain fail-closed.
- `block-circuit` retains legacy block-proof wrappers and statement helpers; new native blocks do not construct a block proof.
- `transaction-circuit` provides the ignored release test `compressed_level5_radix2_roundtrip_benchmark`, which constructs, proves, parses, and verifies the exact 64- and 128-lane SmallWood candidates and reports proof bytes plus proving and verification latency.

## `consensus/`

- Rust crate `consensus` exposes `BlockBuilder`, ledger-state transition helpers, and PQ signature utilities that miners call w
hen assembling payloads.
- The proof-bearing block boundary is backend-neutral:
  - `ProofEnvelope { kind, verifier_profile, artifact_bytes }`
  - `TxValidityReceipt { statement_hash, proof_digest, public_inputs_digest, verifier_profile }`
  - `TxValidityArtifact { receipt, proof }`
  - `ConsensusBlock` carries canonical ordered `tx_validity_claims`; `proven_batch` and `block_artifact` are absent on new blocks and retained only for historical wire compatibility.
- New imports use `InlineRequired` and verify every native transaction artifact independently. `validate_native_block_proof_policy` is the shared pre-verification gate for mined, announced, replayed, and sync-imported native blocks, and mining preflight calls the same policy before decoding transaction artifacts. It binds authorization to `best_height + 1`, admits the active V4/Gamma binding, and permits V2/Beta or V3/Beta only inside an explicit bounded historical authorization. Recursive candidate artifacts use a separate bounded authorization. The production `KernelManifest` configures neither historical authorization, so the retained compatibility decoders are not active block-admission routes.
- Native `tx_leaf` verification derives `TransactionVerifierInputs` from the public transaction and serialized STARK inputs, calls `expected_balance_tag_from_verifier_inputs`, and requires the reconstructed tag to equal `tx.balance_tag` before `verify_transaction_proof_bytes_for_backend` runs. Receipt, public-input, proof-digest, backend, and action projections remain separately checked; reconstructing the tag does not replace cryptographic proof verification.
- The consensus crate also exposes the temporary receipt-root backend façade:
  - `experimental_receipt_root_verifier_profile()`
  - `build_experimental_receipt_root_artifact(receipts)`
  - `verify_experimental_receipt_root_artifact(receipts, artifact_bytes)`
  These helpers keep generic layers from importing a backend-specific `superneo-*` crate directly.
- Go benchmarking module `consensus/bench` offers `cmd/netbench`:
  - Flags: `--miners`, `--payload-bytes`, `--pq-signature-bytes`, `--smoke`.
  - Output: JSON summary with `messages_per_second`, `avg_latency_ms`, `pq_signature_bytes` so operators can project miner gossi
p budgets.

## `wallet/`

- The v0.12 receiver format is v5 only, with suite 7 and the full V8 authorization commitment. A canonical lowercase `shca1` Bech32m address has 2,672 characters encoding a 1,663-byte payload. Validate the complete encoding with the wallet decoder. Do not accept older versions or repair truncated input.
- On an existing full store, `private-spend --wallet PATH bootstrap-address --index N` records the index offline and returns a JSON object containing `address_index` and `address`. Index zero is the primary address. Repeating the same index does not rotate it.

- Rust crate `wallet` exposes CLI subcommands via `clap` definitions in `wallet/src/bin/wallet.rs`, covering offline helpers and native node RPC flows.
- `wallet payment-proof purge` manages retained outgoing disclosure records. `payment-proof create|verify` are fail-closed compatibility tombstones because no disclosure proof backend ships.
- `wallet node-sync`, `wallet node-daemon`, and `wallet node-send` are the native node RPC paths for live wallets. One-shot commands accept the native node's plaintext `http://` JSON-RPC endpoint as well as `ws://`; subscription-backed daemon mode still requires `ws://`. PQ-only release wallets reject `https://` and `wss://`; put remote access behind an external PQ-safe transport or host control plane.
- Wallet sync falls back to archive providers for ciphertext recovery when hot DA is pruned. Configure `HEGEMON_WALLET_ARCHIVE_WS_URL` or ensure providers are discoverable via `archive_listProviders`.
- `wallet::disclosure::{DisclosurePackage, DisclosureClaim, DisclosureConfirmation, DisclosureProof}` defines the JSON schema and encoding helpers used to serialize/deserialize proof-of-disclosure packages.
- `wallet::TransactionBundle` and shielded-transfer payloads use `binding_hash` (a 64-byte hash commitment), not a signature.
- `wallet/bench` binary crate (`wallet-bench`) accepts `--iterations` and reports note construction/sec, nullifier derivations/sec, and encryption throughput.

## `walletd/`

- `walletd` is a sidecar daemon that speaks newline-delimited JSON over stdin/stdout for GUI clients.
- Requests: `{ id, method, params }`. Responses: `{ id, ok, result?, error?, error_code? }`. `error_code` is snake_case.
- `status.get` returns `protocolVersion`, `capabilities`, `walletMode`, `storePath`, balances, `pending` entries (still in mempool), `recent` confirmed outgoing entries, note summary, `noteDetails` for recovered inbound notes, `noteAccounting` totals by asset/status, and `genesisHash`.
- In v0.12, `status.get` exposes `primaryAddress` for `walletMode = "full"`. In `"watch_only"` mode address issuance is unavailable. Treat `—` as a display placeholder. Disable address copying, receiving and payout selection whenever the address is unavailable. Never build a destination from viewing-key material.
- `sync.once` and `tx.send` mirror the wallet CLI flows without log parsing. `disclosure.list` remains available for local records; `disclosure.create|verify` return an unavailable error and `status.get` reports `capabilities.disclosure = false`.
- Private multisig requests are `multisig.localSignerTag`, `multisig.accountCreate`, `multisig.accountExportPrivate`, `multisig.accountImportPrivate`, `multisig.accountList`, `multisig.noteList`, `multisig.openingExportPrivate`, `multisig.openingImportPrivate`, `multisig.valueLockSubmit`, `multisig.finalPlan`, `multisig.setupSubmit`, `multisig.approvalSubmit`, `multisig.finalSubmit`, `multisig.approvalCreate`, `multisig.approvalImport`, and `multisig.finalize`. The canonical custody flow is value-lock submit, setup submit for the returned `intentDigest`, approval submit until the hidden threshold is reached, then final submit. `multisig.localSignerTag` returns each signer-tag limb as a fixed-width hex string so JavaScript clients do not lose `u64` precision. `multisig.accountCreate` accepts `policySignerTags: [[hex-string; 5]; 1..=6]` and `threshold: 1..=policySignerTags.length`; legacy numeric limbs are still accepted for non-JavaScript callers. The scalar signer-id API is not exposed. The `*Private` methods move encrypted-wallet private descriptors/openings between signer wallets over an operator-controlled off-chain channel and must not be published as transaction data.
- The daemon holds an exclusive `<store>.lock` file to prevent concurrent access to the same wallet store.

## Protocol kernel and shielded family

- `protocol-kernel`
  - `submit_action(envelope)` is the only live public dispatch surface for proof-native protocol actions.
  - `FamilyRoots` stores the active family roots.
  - `KernelGlobalRoot` commits to the family-root map and is part of the live validity shape.
  - `KernelManifest::binding_allowed(binding, height)` is the active authoring/admission check and does not inherit historical replay permissions.
  - `KernelManifest::block_binding_allowed(binding, height)` admits an active binding or an exact `HistoricalBindingAuthorization { binding, first_height, last_height }`; `historical_recursive_artifact_allowed(height)` independently checks `HistoricalRecursiveArtifactAuthorization` ranges. Range endpoints are inclusive.

- `protocol-shielded-pool`
  - remains the first kernel family backend for shielded commitments, nullifiers, fee accounting, and proof verification
  - does not expose its state-changing calls as a public runtime dispatch surface
  - still implements the underlying action semantics for:
    - per-transfer shielded proofs
    - batch transfer proofs
    - aggregation-mode markers
    - proven block-batch payloads
    - shielded coinbase minting

## Node RPC endpoints

Hegemon-specific RPC methods exposed on the native JSON-RPC server:

Native HTTP JSON-RPC retains its 8 MiB normal body limit and existing resource
bounds. The opt-in `--rpc-methods=public-submit` policy has a separate finite
public request budget (default 4), general per-IP budget (60 HTTP attempts plus
additional batch items/minute), per-IP submission budget (6 attempts/minute),
and public submission concurrency (1, no permit waiting queue). General charging
precedes body parsing; malformed, oversized and timed-out HTTP attempts count.
Worker/response-body ownership retains request capacity until work finishes and
the response body is consumed or dropped. Scheduling/lock waits, socket counts,
OS buffers and remote acknowledgement are not bounded by a time guarantee.
The default and `auto` remain
safe. See [public wallet integration](PUBLIC_SUBMIT_WALLET_INTEGRATION.md) for
transport identity, CORS, exact limits and retry semantics. Privileged DA sidecar
uploads remain local/operator-only; public clients need self-contained inline
requests. An explicitly source-authorized Development recovery route's separate
body allowance does not grant public-submit access to that action family.

- `hegemon_miningStatus() -> MiningStatus`
- `hegemon_startMining(params?: { threads: number }) -> MiningControlResponse`
  - Unsafe-only local/operator control RPC. Requires explicit `--rpc-methods=unsafe`; `auto` resolves to safe-only.
- `hegemon_stopMining() -> MiningControlResponse`
  - Unsafe-only local/operator control RPC. Requires explicit `--rpc-methods=unsafe`; `auto` resolves to safe-only.
- `hegemon_compactJob(params?: { auth_token?: String }) -> CompactJobResponse`
- `hegemon_submitCompactSolution(request: { worker_name: String, job_id: String, nonce: String, auth_token?: String }) -> SubmitPoolShareResponse`
- `hegemon_poolWork(params?: { auth_token?: String }) -> PoolWorkResponse`
- `hegemon_submitPoolShare(request: { worker_name: String, nonce: String, pre_hash: String, parent_hash: String, height: u64, auth_token?: String }) -> SubmitPoolShareResponse`
- `hegemon_poolStatus(params?: { auth_token?: String }) -> PoolStatusResponse`
- `hegemon_submitTransaction(...) -> { success: false, error: String }`
  - Disabled compatibility stub, omitted from `rpc_methods` discovery; its direct-call refusal remains compatible. Wallets and applications must use `hegemon_submitAction` for live native protocol actions.
- `hegemon_submitAction(request: NativeActionRequest) -> SubmitActionResponse`
  - Local `unsafe` retains existing action routing. Opt-in `public-submit` permits only the existing shielded-pool PrivateSpend family 1/action 15, subject to unchanged source/network/version capability checks. Its hidden ordinary/HTLC/policy/treasury witness branches are not distinguishable by RPC. Other explicit families, candidate artifacts and coinbase remain unavailable on this public path.
  - Canonical payload/state checks and independent proof verification precede mempool staging. Inline proof/action bytes and action identity are preserved. Existing single-flight and bounded negative-cache checks remain; public verification uses separate capacity and cannot take reserved local permits. Block import still re-verifies the artifact.
  - Each submission in a batch consumes admission independently. Capacity denial is explicit; timeout/disconnection does not prove rejection. Retain uncertain inputs and reconcile/retry the same action bytes rather than creating another spend.
- `hegemon_consensusStatus() -> ConsensusStatus`
- `hegemon_isValidAnchor(anchor_hex: String) -> bool`
  - Read-only wallet precheck. Accepts a 48-byte commitment-tree root as hex, with or without `0x`, and returns whether the native commitment tree recognizes it.
- `hegemon_telemetry() -> TelemetrySnapshot`
- `hegemon_storageFootprint() -> StorageFootprint`
- `hegemon_nodeConfig() -> NodeConfigSnapshot`
  - Safe RPC returns only chain identity and method-policy fields with `redacted=true`.
  - Unsafe local/operator RPC returns base path, listen addresses, bootstrap nodes, PQ verbosity, and peer limits.
- `hegemon_peerList() -> Vec<PeerDetail>` (connected PQ peers with address, direction, best height/hash, last-seen seconds)
  - Unsafe-only local/operator topology RPC.
- `hegemon_peerGraph() -> PeerGraphSnapshot` (direct peers plus reported peers from discovery)
  - Unsafe-only local/operator topology RPC.

Compact mining RPC notes:
- `hegemon_compactJob` is the preferred compact-job miner surface. It exposes a stable `job_id`, `pre_hash`, `parent_hash`, and share/network targets without assuming an implicit `u64` nonce.
- `hegemon_submitCompactSolution` accepts a 32-byte nonce (`0x`-prefixed hex) plus the advertised `job_id`.

Legacy / experimental pool-worker RPC notes:
- `hegemon_poolWork` exposes the current authoring template to pooled hash workers.
- `hegemon_submitPoolShare` remains as a compatibility path and now also accepts a 32-byte nonce (`0x`-prefixed hex); full-target solutions are forwarded into the mining coordinator.
- `hegemon_poolStatus` reports aggregate and per-worker share accounting for the current process.
- These pool-worker RPCs are not part of the current default desktop flow. They remain in-tree for compatibility and experiments; work templates contain independent transaction proofs and no recursive block artifact.

`CompactJobResponse` fields:
- `available: bool`
- `job_id: Option<String>` (hex)
- `height: Option<u64>`
- `pre_hash: Option<String>` (hex)
- `parent_hash: Option<String>` (hex)
- `network_bits: Option<u32>` (compact PoW bits)
- `share_bits: Option<u32>` (compact bits; defaults to network difficulty unless `HEGEMON_POOL_SHARE_BITS` is set)
- `reason: Option<String>`

`PoolWorkResponse` fields:
- `available: bool`
- `height: Option<u64>`
- `pre_hash: Option<String>` (hex)
- `parent_hash: Option<String>` (hex)
- `network_difficulty: Option<u32>` (compact PoW bits)
- `share_difficulty: Option<u32>` (compact bits; defaults to network difficulty unless `HEGEMON_POOL_SHARE_BITS` is set)
- `reason: Option<String>`

`SubmitPoolShareResponse` fields:
- `accepted: bool`
- `block_candidate: bool`
- `network_target_met: bool`
- `error: Option<String>`
- `accepted_shares: u64`
- `rejected_shares: u64`
- `worker_accepted_shares: u64`
- `worker_rejected_shares: u64`

`PoolStatusResponse` fields:
- `available: bool`
- `network_difficulty: Option<u32>`
- `share_difficulty: Option<u32>`
- `accepted_shares: u64`
- `rejected_shares: u64`
- `worker_count: usize`
- `workers: Vec<PoolWorkerStatusEntry>`

`PoolWorkerStatusEntry` fields:
- `worker_name: String`
- `accepted_shares: u64`
- `rejected_shares: u64`
- `block_candidates: u64`
- `payout_fraction_ppm: u64` (accepted-share fraction scaled by 1,000,000)
- `last_share_at_ms: Option<u64>`

`PeerDetail` fields:
- `peer_id: String` (hex)
- `address: String` (`ip:port`)
- `direction: String` (`inbound` | `outbound`)
- `best_height: u64`
- `best_hash: String` (hex)
- `last_seen_secs: u64`

`PeerGraphSnapshot` fields:
- `local_peer_id: String` (hex)
- `peers: Vec<PeerDetail>` (direct peers)
- `reports: Vec<PeerGraphReportSnapshot>`

`PeerGraphReportSnapshot` fields:
- `reporter_peer_id: String` (hex)
- `reporter_address: String` (`ip:port`)
- `reported_at_secs: u64`
- `peers: Vec<PeerGraphPeer>`

`PeerGraphPeer` fields:
- `peer_id: String` (hex)
- `address: String` (`ip:port`)

Archive market RPC methods exposed on the native JSON-RPC server:

- `archive_listProviders() -> Vec<ArchiveProviderEntry>`
- `archive_getProvider(account_id_hex: String) -> Option<ArchiveProviderEntry>`
- `archive_providerCount() -> u32`
- `archive_listContracts(account_id_hex: String) -> Vec<ArchiveContractEntry>`
- `archive_getContract(contract_id: u64) -> Option<ArchiveContractEntry>`

Block validity and data-availability RPC methods exposed by the native node:

- `block_getCommitmentProof(block_hash: H256) -> Option<CommitmentProofResult>`
  - Compatibility endpoint. Active native blocks have no block commitment proof, so it returns `null`.
  - `CommitmentProofResult`: `{ proof_bytes: Bytes, public_inputs: CommitmentProofPublicInputs }`
- `da_getChunk(da_root: H256, chunk_index: u32) -> Option<DaChunkResult>`
  - Returns an erasure-coded chunk and its Merkle proof for the given DA root.
  - `DaChunkResult`: `{ chunk: Bytes, merkle_proof: Vec<H256> }`
- `da_getParams() -> DaParams`
  - Returns global DA parameters (chunk size, sample count, encoding scheme).
- `da_submitCiphertexts(request: { ciphertexts: Vec<String> }) -> Vec<SubmitCiphertextsEntry>`
  - Unsafe-only proposer/local staging RPC. Stages ciphertext sidecars for `*_sidecar` shielded submission paths and requires `--rpc-methods=unsafe`. Request-count and staged-capacity admission are Lean-conformance-checked against the production native helper.
  - Staged ciphertext bytes live only in proposer-local RAM; a node restart drops them and clients must restage.
- `da_submitProofs(request: { proofs: Vec<{ binding_hash: String, proof: String }> }) -> Vec<SubmitProofsEntry>`
  - Unsafe-only proposer/local proof staging RPC. Request-count, staged-capacity, proof binding-hash metadata, nonempty proof, and proof byte-cap admission are Lean-conformance-checked against the production native helpers.
  - Large proof batches must be chunked to stay below the native 8 MiB JSON-RPC request-body cap.
  - This upload path canonicalizes the supplied binding hash and response hash, but it does not verify `tx_leaf` proof bytes at upload time. Full proof validity is enforced before a referencing action enters the ready pool and again when the ordered block proofs are imported.
  - Staged proof bytes live only in proposer-local RAM; a node restart drops them and clients must restage.
- `da_submitWitnesses(...)`
  - Deliberately disabled. Witness sidecars are rejected because they may contain secret material and must not be uploaded over RPC.

Legacy block-proof and prepared-candidate RPC endpoints
(`block_getRecursiveProof`, `epoch_*`, `prover_listArtifactAnnouncements`, and
`prover_getCandidateArtifact`) are not active runtime endpoints. Candidate
artifact submission is retired; new blocks carry independent native SmallWood
transaction proofs.

`CandidateArtifactResponse` fields:
- `artifact_hash: String` (`0x`-prefixed hex)
- `tx_statements_commitment: String` (`0x`-prefixed hex)
- `tx_count: u32`
- `proof_kind: String`
- `verifier_profile: String` (`0x`-prefixed 48-byte digest)
- `candidate_txs: Vec<String>` (SCALE-encoded extrinsics as `0x` hex)
- `payload: String` (full SCALE-encoded `CandidateArtifact` as `0x` hex)

## Documentation hooks

Every module README now contains a **Doc Sync** section referencing this file plus `DESIGN.md` and `METHODS.md`. When adding a new API surface, ensure:

1. Function signature and expected behavior are documented here.
2. DESIGN.md explains how it fits the architecture.
3. METHODS.md instructs operators/testers how to exercise it.

Failure to update all three will cause CI docs checks (see `.github/workflows/ci.yml`) to fail.
