## 0. Design goals (what we’re optimizing for)

The controlled-asset Development integration uses the existing V8 note tree,
canonical positions and global spent-nullifier set. Its separate typed asset
authority is constructed from the exact fresh Development manifest and compiled
spend/admin identities; it grants no production authority. The manifest commits
zero-supply public registry rows, ordinary credential depths 4/8/16, bounded
depths 4/8, the unchanged 2 MiB inner proof cap and one asset action per block.
Bounded depth 16 rejects before proving or admission. Each accepted asset spend
appends three outputs and consumes its asset/native inputs in that shared pool.
Registry and consumed-administrator-action snapshots publish in the same sled
transaction as native block state, and rollback/replay restore the corresponding
canonical snapshot.

The moving-chain Development implementation retains its finite qualification scope. A proof keeps
its original canonical reference parent H, hash and block-end note root while the
actual inclusion parent P may satisfy `H <= P <= H+12`. Inclusion is at P+1, so the
eligible blocks are H+1 through H+13. The relation checks each active private
credential expiry E and `E-(H+12)` as 48-bit integers; host validation rejects an
unrepresentable H+12. Thus E covers P, using the existing parent-height expiry
convention. Bounded-policy `not_before` remains checked at H; advancing P cannot
activate a branch that was unavailable at the reference.

The reference checkpoint authenticates the issued-asset registry separately from
the static stablecoin root. The complete registry root at H must equal the current
root at P, and the public policy must match the complete current row. Freeze,
revocation, credential-depth changes and any other registry-root change stale the
proof immediately, even if another asset changed. Supply accounting, issuer mint
policy and global nullifier freshness are checked at P. Administrator updates use
the current prepared before/after rows, preserve issuer configuration and counters,
check their public expiry at P, and retain consumed action identities. Canonical
reference receipts bind both H and P; reorg replay restores registry/admin history
with the shared note/nullifier pool and revalidates the selected reference.

The spend relation has a fresh v3 source identity with the same 134 public words;
the administrator relation and proof backend parameters are unchanged. The fresh
manifest-derived network identity commits the moving-chain policy, so manifests,
genesis identity and affected proofs must be regenerated. Historical exact-parent
certificates and measurements remain conditional on their frozen source pins.
They do not qualify this changed relation or continuously moving-chain lifecycle.
The actual V10 moving-chain lifecycle passed with 13 genuine proof candidates
(8 asset, 4 administrator and 1 native), 21 unique checks and 22 observations.
All 11 owned processes were reaped and the serialized guard exited zero.
The retained native receipt is SHA256
`476dfcdf4960cfd838600b2d5ef0218b0eea4f0c39fc7a3d4103a94aedbacbc0`.
The [final handoff](.agent/stablecoin-moving-chain-v1/FINAL_HANDOFF.md) binds the
source package and separate conditional security disposition; lifecycle success
does not supply a cryptographic security assumption.

Five admitted asset geometries (ordinary depths 4/8/16 and bounded depths 4/8)
retain `D <= 14088`; bounded depth 16 remains excluded. Fresh lifecycle evidence
covers ordinary depth 4 and bounded depth 4 only. The V10 inventory is 13 genuine candidates (8 asset, 4 administrator, 1 native).
The focused summary records 101 passing test executions, not distinct tests, with
3 ignored. The three-gate aggregate-reorg regression generated zero proofs;
nine retry fixtures are separate bounded helper checks.


The three source-bound conditional arguments are: (1) current CSR/public134
binding and geometry under accepted-source/decoder interpretation; (2) issuer,
credential and administrator authority on the same recovered packet and physical
execution, with the normalized chosen-context seven-game bound; and (3) the actual
witness-free V10 operational public simulator for source bytes/errors and the same
persistent physical oracle lifetime. Witness indistinguishability is not a
substitute for the third endpoint. These arguments retain PR205, exact source and
compiler/serialization/platform interpretation, fresh RNG/field coins, F1 recovery
and efficient extraction, authenticated provider provenance, primitive and
chosen-context game hypotheses, the same physical shared QRO, query/lifetime
bounds and `ExternalAdaptiveReprogramming`. They grant no unconditional backend
security or production authority. The final conditional disposition and review
are recorded separately in
`.agent/stablecoin-moving-chain-v1/changed-arguments/final-security-staging-v6/final-security-v1.json`;
that receipt must be verified before the integration handoff is finalized.

The design goals are:

1. **One canonical privacy pool** (no fragmented upgrade pools).
2. **End-to-end PQ security**

   * No ECC, no pairings, no RSA anywhere.
   * Only:

     * Lattice-based KEM/signatures (NIST PQC: ML-KEM, ML-DSA, etc.), ([NIST][1])
     * Hash-based commitments, Merkle trees, PRFs,
     * Hash-based or STARK-style ZK.
3. **Transparent proving system**

   * No trusted setup.
   * SNARK/STARK based only on collision-resistant hashes (FRI-style IOPs etc.). ([C# Corner][2])
4. **Note-based mental model**: UTXO-ish “notes” with strong privacy, plus viewing keys.
5. **Upgradability**: built-in versioning and “escape hatches” for *future* PQ breaks.
6. **Secure, seamless, delighting UX**: wallet, release-coordination, and miner/operator touchpoints must keep the PQ stack invisible,
   provide ergonomic flows across devices, and surface positive confirmation cues so users feel safe and delighted without
   facing operational friction.

Everything else is negotiable.

---

### 0.2 Admin posture (production/testnet)

* **No sudo, validator session, or superuser module** in production/testnet genesis. The PoW chain runs without validator sessions.
* The live chain has no on-chain governance path. Protocol changes ship through socially adopted release lines and PoW uptake, not a built‑in superuser key.

### 0.2.1 Explicit network identity

New development, pre-mainnet and mainnet native profiles select a validated public
manifest. Its digest commits the profile, genesis parameters, compiled consensus
`rules_hash`, mandatory `launch_reference_rules_hash` and exact public funding
recipient. Both rules fields must equal their compiled lowercase 64-hex values.
The launch field separately commits the block-end reference policy described
below; the historical header rules bytes remain unchanged. Native PQ peer signatures and session
keys authenticate this digest; genesis, mined headers, block import, reorg,
persisted-chain reload and body transport use the same selected identifier.
Omitting the explicit profile preserves the legacy identity and signature
preimages. Network-specific operation intent and proof context remain necessary
for transaction replay protection; header and transport isolation alone are not
that proof. Legacy bridge and unbound shielded routes reject on explicit profiles
until network-bound successors are separately qualified. See
[pre-mainnet rehearsal](runbooks/pre_mainnet_rehearsal.md) for manifest and
isolated operator paths. No profile selection grants production proof authority.

Adding `launch_reference_rules_hash` changes the compact typed JSON and therefore
all explicit manifest-derived chain IDs and manifest digests. Older explicit
manifests reject because the field is missing; regenerate the manifest and its
matching wallet/release identity before qualification, and use a new base path.
Omitted-profile legacy identity, genesis and signature bytes stay unchanged.

The approved launch-reference integration at `a16194cca` preserves every proof's
original public statement and carrier bytes. RP06, HTLC Claim and Refund may
reference a canonical block-end note root at height H when the actual inclusion
parent P satisfies `0 <= P - H <= 12`; their eligible inclusion heights are
H+1 through H+13. Reference checkpoints begin at activation minus one.
HTLC Lock requires P=H because its timeout is checked at its
original reference. A block-end root includes every accepted transaction output
and the final miner and funding outputs. State authenticates at most 13 linked
canonical or already validated staged checkpoints and checks a receipt bound to
the selected parent height/hash and actual inclusion height. Ordering hints
cannot authorize state, and orphan roots are not canonical references.

The source capability must independently authorize the exact route, proof bytes
and actual inclusion height in its finite `[activation, end)` interval. Typed
state replay permits empty blocks and trailing reward commitments across these
boundaries while stored genesis/static-root identity remains checked. Complete
native reward actions retain their separate source activation and retirement
gates; the typed state fixture does not bypass those gates. The manifest policy hash
cannot widen that interval or install authority. Production capability registries
remain empty; the approved source integration still needs its affected compiler,
policy and genuine unchanged-carrier lifecycle checks.

### Testnet-only shielded deposits

The opt-in [local bridge experiment](docs/BRIDGE_DEPOSIT_TESTNET.md) adds an
ordinary shielded spend with a protocol-controlled lock. The candidate verifies
a destination-bound debit against the shared V8 note history and stores the lock
and change atomically. The trusted route supplies the destination EVM chain ID
alongside the settlement address. The [shared schedule](protocol/kernel/src/bridge/bridge_deposit/schedule.rs)
pins the dedicated testnet by chain ID, genesis and manifest digest. A
reviewed release must also pin a height, settlement address on Sepolia and
debit proof identifier. Only the opt-in
`bridge-4c-sepolia` build selects the dedicated release at height 472.
The base feature alone still has an empty schedule.

The wallet and node check the candidate height on each branch. Below the
boundary the ordinary rules still apply, including after a rollback. The
node accepts submissions only through private loopback RPC in unsafe mode.
It reconstructs the action from the exact public arguments. The dedicated validator supplies ordered message bytes and exact headers on loopback by block hash. An identical
retry can recover the acknowledgement for one admitted action. The public
submission policy and mainnet authority remain unchanged.

The Anvil fixture on 31337 requires a Rust test build with
`bridge-deposit-fixtures`. Both local rehearsals exercise the mempool, block
construction and fork choice in temporary databases without network tasks.
They select block 121, the first spend of a mature reward, for testing.

Canonical action bytes carry the lock. The test exports each branch as a
snapshot of public headers and ordered messages. A claimant can use one
snapshot and a disposable Anvil chain to locate a deposit and build a claim.
Ethereum's relay determines which branch can pay. The test runs offline.

The [live experiment](node/src/native/live_local_bridge.rs) uses the Anvil
fixture. One miner and one independent validator keep separate databases across
restarts. The miner hands off complete blocks through a private directory.
The wallet scans a block only after the validator has checked it. The prover
and claimant consume only the checked headers and ordered messages. The
validator writes a public projection for each height before moving the tip
pointer. A separate bridge process serves these files on loopback.
These processes share a computer and do not model independent operators.

Version 1 permits one deposit per spend. Its two-byte ordinal is always zero.
Every message in the block counts toward a shared limit of 18, including
messages from other applications. This keeps every permitted root within
the local relay's single BLAKE3 chunk. The separate limit on proof-bearing
actions remains eight. The test fixture still rejects legacy outbound actions.

The opt-in wallet reserves the original notes and pins the deposit intent in
its encrypted spend journal. It saves the whole authorized action before
delivery and records exposure before calling the local node. A lost response
or a rollback can trigger another delivery of those exact bytes. Only a
canonical receipt establishes inclusion. Wallet submission depends on neither
Ethereum nor a proof publisher.

Before encryption the wallet independently randomizes the order of its two
inputs and two change slots. Sorted public tags keep the deposit ID stable.
After exposure, expiry alone leaves the notes reserved. On the local test
chain an owner can explicitly retire an expired, unmined action against a
specific synced tip. This requires checking payment on the destination and
accepting the risk of linking a future spend. The wallet retains the journal
and reinstates the hold if the reference becomes live again.

### v0.12.3 maintenance distribution

The maintenance decision is scoped to the unchanged native source and network
of the governance refresh. Each of four platform reviews covers the canonical
treasury allocation, maturity, fork replacement and replay. The treasury
recipient stays fixed. Only disposable actors exercise backup restoration and
spending. Official custody and withdrawal remain outside this claim. The full
launch decision retains its original obligations. Neither permits public cutover.
For maintenance, packaged genesis and payment behavior have distinct
evidence. Each production package must match the production identity at
height zero. An isolated Development history can demonstrate payment
behavior when it uses the published public funding destination, the
source proof relation and two separately built test processes. Its
authority is confined to disposable stores. The production and
Development network identities must differ.
See [release evidence](docs/releases/SMZL_REVIEW.md).

### 0.3 Native node cutover posture

For a single missing winning sibling delivered by sync, the v0.12.3 node
can reuse the announcement importer and the verified parent checkpoint.
Request binding and exact stored-record classification precede dispatch.
Publication still checks the state generation and storage health. Missing
checkpoints and longer competing branches retain full validation. A failed
checkpoint or readback remains an error. The bounded import queue coalesces
identical inline announcements or identical known locators separately.
Each requested response retains its own request and completion state.
Only the writer that publishes a new canonical block reports an import.
A verified parent that drops out of the bounded cache during replay can
still be used for that snapshot if the parent record matches exactly.
An absent parent before replay selects full verification. A present but
invalid checkpoint never selects this fallback.

The [v0.12 SMZL identity](docs/releases/V0.12.md) binds the release target, timestamp, public treasury and proof route. H0 is the immutable ASERT anchor and the combined rules apply at H1. Ordinary launch requires explicit mainnet selection, the registered manifest and a listener. Omission keeps Legacy. The CPU identity is restricted to the historical test graph. The isolated launcher checks supplied pins before startup. Production and publication approval are separate and remain closed.

The v0.12 production decision is separate from the build contract. The reviewed subject binds the native inputs, workflow, history, proof relation, verifier and platform product descriptors. A release containing the node or protocol changes requires a source-pinned independent evidence index. A separate read-only workflow qualifies reviewed wallet-only patches against an immutable baseline. That workflow cannot produce a node, change launch authority or publish a tag. A local package, its test receipts and a matching network identity carry no launch authority.

For a known SMZL network, require the exact H1 mint and spend routes before opening any node store. An incompatible historical source must fail at startup. In CPU tests only, verify the original and current source digests against the same 40 program files and each respective lock. Use the original wire context and registry for the CPU chain and the current implementation to verify proofs. This test path grants no production authority.

On fresh-chain restart, reconstruct up to 512 recent post-states from the
canonical bodies. Stage them privately until forward V8 replay, exact state
and index checks, pending validation, ASERT reconstruction and checkpoint
checks succeed. Only then install the bounded tail in the process cache.
Reorgs still require an exact verified ancestor. Durable checkpoint presence
alone grants no trust.

The selected v0.11 successor tuple is the exact circuit-12 PrivateSpend
pre-mainnet identity in [the source configuration](config/v011-release-successor.json),
with relation digest `b9d22c2f…`; earlier source-pinned qualification and G8
receipts retain their predecessor identities. The current successor contract
qualifies exact reviewed source, backend verification and isolated height-zero
startup. It does not by itself establish current-network full lifecycle or
mainnet deployment authority. [The security policy](SECURITY.md) records the
conditional proof and implementation boundaries.

The header/RPC `supply_digest` remains a checked gross coinbase counter.
Historical per-block rules add subsidy plus included fees when coinbase exists.
After a combined treasury activation, the counter instead adds the actual created
coinbase-note values, including recycled fees; pending treasury entitlement stays
separate. Recycled fees make this different from net issuance or circulating
wealth; the 21M schedule cap is not a bound on this counter. See [native supply accounting](docs/NATIVE_SUPPLY_ACCOUNTING.md).
This clarification changes neither the header nor its accepted arithmetic.

**v0.11.1 restart correction.** Canonical startup reconstructs ordinary state
and performs one independent forward V8 proof-verification pass before exposing
services. It does not reinterpret historical blocks as forks from the loaded
final tip. Full fork verification remains on live import/reorganization and
standalone replay. The correction changes startup work and diagnostics only;
network identity, state formats, proof equations/bytes and monetary rules remain
unchanged.

**Ongoing native HGN admission (October22,2026).** The source-owned common
PrivateSpend capability can explicitly omit both release expiry and cumulative
accepted-proof quota. Only this exact HGN mode permits paired absence; partial
absence, missing source authority and ongoing historical/Development modes reject.
Network, genesis, manifest, relation and route binding still apply. Per-block
action/proof-byte ceilings, canonical fresh references, nullifiers, proof checks,
individual HTLC deadlines and120-block reward maturity are unchanged. The persisted
proof count is exact audit state in this mode; it does not stop transactions at
the historical621730874 threshold. Its existing eight-byte codec, per-block checks
and arithmetic-overflow rejection remain. Finite historical modes retain their
original source limits. Wallet finite-context bytes remain compatible; storage
value0 denotes the previously invalid absent end, while runtime types use Option.

The current source is the 86-word/688-byte
`Hegemon.PrivateSpend.BoundedPolicy.CompFF01.Packed.v4` relation, circuit 12, with
837 packed rows, 21,320 linear equations, 721 nonlinear batches, packing 64
and constraint degree 7. The compact SMZL/q38 configuration has 441 heads and
DECS degree 478, with six PIOP openings, rho 5, beta 2 and eta 5. Its
`HGPSLC02` common carrier retains 5,784 fixed bytes including two opaque
2,608-byte ciphertexts. Five current proof cases generated and verified
171,281-byte proofs and encoded 177,065-byte carriers; the inner proof is
4.65% larger than the retained 163,665-byte baseline. The source limits are
171,848 proof bytes and 177,632 carrier bytes. Compiler packing preserves
ordinary, treasury, bounded-policy, height-lock, HTLC and private-authorization
semantics; it does not remove branches or change the native monetary rules.

The compact q38 count/recovery envelope and fresh source composition have
checked receipts and scoped independent reviews. Their qualification must
bind the exact v4 relation and 41 source inputs. Earlier v3/q58 and 77-word
endpoints remain evidence for their original identities, not authorization
of this compiler. Inclusive source accounting charges prover, verifier and
trace attempts separately, including partial, failed and unused attempts.
External mathematical resource conditions are not blockchain transaction quotas.
Primitive-game, ideal-oracle, independent-coin, adaptive-QROM, finite F1
extraction, source/compiler and serialization assumptions remain explicit;
the separate soundness and privacy games yield no unconditional or joint
128-bit claim. The exact current binaries passed the six-action, same-identity
HGN single-key lifecycle and native public treasury readback after a clean
restart. G8 also requires the independently reviewed composite and all five
final source/artifact acceptance checks. Record actual clearance in a detached
acceptance receipt; documentation alone grants no release authority. No
deployment or production authorization is claimed.

**HGN-only launch scope (October 22, 2026).** Pre-mainnet and mainnet launch
with native HGN, the 120-block miner/treasury reward maturity, native bounded
policies and HTLCs. Controlled assets, privileged asset recovery and merge
mining are deferred. Keep the Development implementations and their retained
evidence for a later separately qualified consensus upgrade. Selected launch
proof authority has no asset or recovery authority. Node RPC discovery and
readback require exact source-authorized Development selection; submission
rejects the four asset/recovery action IDs before decoding their payloads.
The shared block/import/replay verifier independently requires that authority.
Ordinary walletd builds reject asset/recovery mutations before RPC, reservation
or proving, and generic send/plan require every recipient to use native HGN.
Compiling Development support grants no authority to pre-mainnet or mainnet.
These boundaries leave the native proof equations and framing unchanged;
final source/artifact review, identity-bound lifecycle and release authorization
remain separate requirements.

The separate [qualified asset V1 candidate](docs/STABLECOIN_ASSET_V1.md) adds
proof-backed issued-asset transfer/mint/burn, native fee accounting, current
credential checks, freezing and separate administrator controls. Its finite
Development route is distinct from production activation. The moving-chain
revision described above requires the final conditional acceptance bundle and
grants no production authority. Its changed source and public asset/policy
metadata require the exact source, security and lifecycle evidence linked above. The tested parent bounded policy evaluator is shared by native and asset
relations. Current asset rules wrap every authorization alternative, including
height/hash conditions and committed public secret release. Ordinary and combined
asset geometries are explicitly disclosed in a fresh 134-word statement. Native HGN administrative and monetary rules remain unchanged.

**Historical privacy-redesign evidence.** The earlier development HTLC/RP06
split exposed spend family and HTLC operation in public carrier bytes. A
public-byte reproduction classified all 20 retained fixtures. Those paths did
not satisfy private spend semantics. The replacement design uses one common
public schema, fixed slots/proof geometry and private constrained selectors
for ordinary, treasury and HTLC spending. It preserves public subsidy issuance
at `floor(subsidy/5)`. The earlier static six-operation relation, opaque
2,608-byte ciphertexts, exact common carrier and typed wallet construction were
development candidates. Historical pre-feed-forward source-v4 candidate proofs (ordinary, approval, final, lock, claim and refund) share the fixed SMZD geometry: 1,925,669 inner bytes and 1,931,413 bytes per complete carrier. The retained proof-progress/per-branch receipts record exact carrier decoding and unchanged inner-proof checks for source relation digest `9a81b991d2fab104d0ec261b16765a8b5640d97431e2b1189ecc9da433195daa6232124c6e293d324a83d7180694d03f3898502877c8c949a6528848feefd080`. Source-v2 variable-length and source-v3 fixed-frame proofs remain historical. Wallet private-spend 25/25, CLI cargo check, native common 5/5 and protocol 5/5 checks pass; the native exact six-carrier/tampering unit test and optimized CLI build/`--help` also pass with constructed references. Those candidate proofs and focused checks did not close the eight qualification gates at that checkpoint. Current86 conditional security qualification is recorded above; the fresh current-binary lifecycle and release authority remain separate. See the [historical private spend ExecPlan](.agent/native-private-spend-redesign-20261005.md).

PR205 supplies the composed soundness, privacy, authorization and conservation
foundation. Reuse its initialized oracle/physical compiler, adaptive accounting
and opened-tape conditioning. The following retained q58/Chron/WPCS
geometry and 77-field statement describe the historical predecessor; the compact
SMZL/q38 successor requires its own exact source binding. Match raw roles, public
heads/selectors/aborts and query ledger under the same disclosed trusted
Rust/compiler and primitive assumptions. Efficient extraction remains an
inherited open boundary. The
[reuse crosswalk](.agent/private-spend-pr205-reuse-20261005.md) records the exact
premises and changed bindings.

The current release scope preserves PR205's disclosed Rust/compiler and
primitive interpretation assumptions. Universal Rust equivalence, exhaustive
per-row reconstruction and a Rust quantum-query lifetime limiter are outside
the release scope. The required mathematical delta is the repaired compression
equation/current roles, current Q58 parameters and the complete public-proof
game with its original state, oracle history, selectors and error outcomes.
The total-query bound remains conditional on `Q <= 3 * 2^64`; removing the
runtime limiter does not make that hypothesis or production authority true.

The current G1 endpoint
`NativePrivateSpendCurrentNativeHistoryJoin.current_native_final_authorization_or_failure`
covers a satisfying current six-case relation and a source trace with the
disclosed PR205 F1 native raw-note table, append-prefix and depth32 frontier
interpretation. It derives original credential-backed Approval lineage and
Final authorization, or the explicit current history, Final, native Merkle or
final-snapshot failure predicate. Occupied zero-value Approvals are included;
Final requires at least two distinct `Fin 3` signer slots with the exact
context/bitmap and increasing source stages. Distinct slots do not establish
independently controlled keyholders.

The failure predicates use the current NOTE sponge and COMPFF ordered-node
hash, raw ordinary-recipient/accumulator equality, accumulator/value/HTLC
role failures and the exact native empty-owner SINGLE target from
`[1,0,0,0,0]`. G3 must separately connect verifier acceptance to a satisfying
assignment. G7 must bind these literal current predicates and their event
mass in the same execution; historical key-only or zero-target advantages
are not inherited implicitly. The G1 semantic implication supplies no
standalone numerical cryptographic bound or production authority.

G2 qualifies the exact current carrier/parser/context, common77 statement,
checked graph/profile and raw chronological constructors under unchanged
PR205 F1 implementation trust. Independent review authenticated541 runtime
source pins,70 applied formal sources, four retained constructor checks and
six current native proof/carrier pairs with predecessor rejection evidence.
This finite binding qualification proves no universal Rust equivalence and
does not close G3 accepted-invalid/prequery/extraction or G5 history bounds.

The retained 77-word G4 kernel-checked endpoint is
`NativePrivateSpendQ58CurrentInitializedCompletePublic.current_initialized_complete_public_below_128`.
It compares the honest historical SMZD source with a public-only simulator for
the complete public proof and error outcome. The common public view retains
commitment labels and tree layers, D/Q and FPP challenge state, six witness
openings and reconstructed masks, PCS partials and LVCS tails/subsets, all58
selected indices and tapes, authentication context and the full error outcome.
The same arbitrary public caller receives that full view in both games.
Source/public transformation and unopened-leaf erasure are derived; no desired
response-binding or prior-membership hypothesis supplies the privacy result.

The conditional loss is `freshLifetimeLoss(Q) + 4*Q/2^256 < 2^-128` for
inclusive `Q <= 3*2^64`. The contract assumes an honest satisfying current
relation, ideal SHA512/oracle and independent coins, external adaptive
reprogramming/GHHM, and the same normalized pre-oracle registers initialized
with an empty CMS. The public caller and its future mode are shared and its
queries are charged. Native/compiler/serialization interpretation remains
trusted under PR205 F1. G4 qualification requires the exact complete38-root
cohort, independent actual review and application of the17 checked source
files. This conditional privacy result supplies no mainnet authority.

The retained 77-word G5 endpoint is
`NativePrivateSpendQ58CurrentPersistentHistory.current_initialized_history_below_128`.
It composes the current complete public-proof simulator over one persistent
oracle/register/CMS history, preserving fixed writes, random branches, aborts
and the same public caller and future mode. The global fresh-table loss is
charged once; unopened-leaf erasure is charged per request. The total loss is
`freshLifetimeLoss(Q) + 4*M*Q/2^256 < 2^-128` for `Q <= 3*2^64` and
`M <= 2^21`.
M counts all proof attempts, including failed and unused requests. Accepted-chain proof counts supply no bound on M. The class requires both the complete real/public compiled query
budget and uniform all-context continuation query bounds, including branches
unreachable in a particular real run. Honest current relation validity,
normalized empty-CMS initialization, ideal SHA512/oracle, independent coins,
external adaptive GHHM and PR205 F1/F4 remain explicit assumptions. This is a
conditional history privacy qualification; it provides no accepted-invalid
soundness or production authority and installs no runtime quantum limiter.

The retained 77-word G3 endpoint is
`NativePrivateSpendQ58CurrentAcceptedSourceInitialized128.initialized_accepted_no_source_witness_mass_below_128`.
For the same produced wire and accepted verifier branch, SourceWitness retains
that producer execution, its actual native stages and prior records, the
canonical decoded source, all polynomial identities and a satisfying current
relation assignment. The raw physical mass of accepted branches without this
same-source witness is below `2^-128`, including satisfiable public relations.
The witness-or-current-event classification and raw full-claim cut are derived
internally on the same execution. Missing claims are charged against their
original unselected branch mass; fixed tables and physical branch weights are
preserved. No supplied classifier, event inclusion, certificate, desired
witness or global-unsatisfiability assumption supplies the result.

This retained G3 qualification uses its historical SMZD/q58 wire,
`COMPFF01`/v2, 14 DECS blocks yielding the actual58 selected samples, the
700-cell matrix in `140*row+column` order and current PIOP opening insertion.
The normalized empty-CMS ordinary-prefix class permits arbitrary
database-independent private contractions without adversarial programming of
SHA512 leaf cells. Both support/read-depth and complete prefix/producer/verifier
queries are charged under `Q <= 3*2^64`. Ideal SHA512/oracle interpretation,
the disclosed F5 numerical/game conditions and PR205 F1 native
Rust/parser/compiler/platform binding remain conditional. The exact final
51-file strict CLI0 cohort, complete three-root Std-only audit, natural reaped
result, independent actual review and selected source postimages supply the
qualification evidence. This proves the source-owned witness-failure mass
bound; efficient extraction remains open. It establishes no full computational
PoK, global G7 composition, source-catalog approval or production authority.

The retained Compact Merkle, DecodedRelation and ExecutableVerifier components
supply their recorded readback, decoded-relation and native-stage facts. The
DecodedRelation legacy conditional Opening theorem remains unselected for the
current wire. Their failed enclosing cohorts remain failed.

At that historical checkpoint, the runtime lowering checker independently checked the graph, CSR row data, all product/copy/padding lanes and exact77 public bindings without inspecting private assignments. This changed the source-owned relation manifest after the source-v3 receipts; those proofs and executable checks remain historical evidence for their pinned source. Current relation, CSR-corruption and range-metadata tests pass; all six pre-feed-forward V4 proofs were generated and verified with 521 source pins before COMPFF01; those artifacts are now historical. The current native six-carrier test also passes with constructed references. Those pre-repair lifecycle and degree13,169 receipts remain historical. The retained degree13,172/q58 count and recovery component passed24 strict validation steps and14 named axiom roots;23 exact source modules are applied. The repaired21M/COMPFF01 candidate also passed the separate six-case local lifecycle with unchanged complete proof bytes. These are component and local-execution results; complete protocol security, independent review and production authority remain open.



Pre-mainnet reward development reserves a separate action12 rather than
reinterpreting action11 carriers. One final internal action appends an exact
miner note followed by a funding note. Funding receives `floor(subsidy/5)`;
miners receive the rest plus all fees. Canonical omission forfeits both shares,
and the funding note is absent only when its amount rounds to zero. A network
manifest pins the complete recipient and seven-word authorization identity.
The permanent threshold treasury requires the RP06 relation successor and
its own reviewed source capability; the existing production selector remains
closed. The feature source and host tests do not establish release authority.

The Development candidate rehearsal is a separate, default-off path. It
requires the `development-candidate` build feature, an explicit
`--development-candidate` opt-in, and a marked candidate manifest that selects
the `Development` profile with its own chain and genesis identity. A funded
manifest pins one immutable recipient; consensus assigns it `floor(subsidy/5)`.
The production capability registry remains empty; candidate identity and
successful local rehearsal do not create production authority. Rehearsal uses
the real RP06/SMZC verifiers and the exact source/reference window. During this
prototype's Lock proof, development mining must pause so the required current
parent remains fixed; that coordination requirement is not a general liveness
claim. Real local Bitcoin Core regtest acceptance is a separate gate from
formal or QROM evidence and from release approval.

The operator path now includes `treasury-v8` notes, attempts,
canonical-position, recovery, and guarded submit commands, plus a disposable
three-signer coordinator. Candidate bytes remain locally retained until the
reviewed digest, exact RP06 carrier, canonical reference, and submit-node tip
checks pass. Ordinary builds still require source-owned launch authority; its
registry is empty, so production submission remains denied. The feature-gated
`--retained-test` path pins an exact Development manifest and is limited to
rehearsal. A local run reached canonical treasury approvals at H20 and H21 and
a 50,000-unit final output at H22; this execution receipt is not source authority
or peer-sync/reorg qualification. Bitcoin Core regtest claim, refund, and scoped
negative checks have executed. Finite Development runs have since exercised
public verification, unchanged
proof-byte relay, persistent restart, fresh-node synchronization and higher-work
HTLC reorg/replay on the isolated runtime. Their receipts and the running
four-node measured soak are finite execution evidence; native cryptographic
qualification and production release authority remain open.

The [current RP05 security scope and review disposition](docs/crypto/RP05_INDEPENDENT_REVIEW_RESOLUTIONS.md)
and [implementation boundary](docs/crypto/RP05_IMPLEMENTATION_BOUNDARY.md)
describe the checked endpoints and SMZA acceptance path. The current RP05
accepted-invalid, authorization, initialized-history conservation and initialized
adaptive public-simulator ZK endpoints now have strict Lean checks and complete
proof-body audits. Their initialization, lifetime/query and primitive-game
hypotheses remain explicit; this is not universal Rust/compiler/OS refinement.
The current fixture/vector and source-owned proof verification pass against
the unchanged RP05 relation. At source inventory `b681b128…`, the fresh
163,281/163,473-byte pair passes in-process lifecycle guard (22.273 seconds) and
actual HTTP/PQ socket lifecycle guard (66.736 seconds) with unchanged carriers,
restart, fresh-node sync and clean shutdown; in-process also covers reorg.
These development qualifications do not select production activation authority.

September20 supply repair: RP04's candidate note-tree default is the
commitment of a known zero-valued native opening, with full SingleKey identity
for `[1,0,0,0,0]`, rather than a raw-zero digest. This removes a separate
fixed-target preimage assumption from native supply accounting. Shared node,
wallet and fixture helpers derive the new genesis root. Persisted node note
state uses `P2V8NT02`; old node state and old-default wallet histories reject
without reinterpretation. No relation row or proof byte is added. This tree
change needs fresh affected evidence; retained old-root passes stay historical.

September20 authorization successor: `HGV8RP05` uses full seven-word V8
signer tags and zero/native accumulator slots, with strictly positive active
ordinary slots. The first Approval has inactive input0 exactly when count
is zero; every later Approval increments a committed bitmap by one fresh
signer. Two inverse witnesses fit existing reserved rows. A104-word intent
projection drops16 forced-zero words, taking13 hash calls instead of15;
the44-word policy takes6 instead of4. Total rows686, degree8,128 hash calls,
q38 and carrier caps are unchanged. Only SMZA leaf inputs gain the directly
included1104-byte canonical public preamble under the v2 leaf domain; no new
proof field is transmitted. Program identities and affected evidence must be
regenerated for this source successor. Legacy48-byte wallet multisig is a
different route and is not rewritten. These source changes now have matching
development qualification, not production activation authority.

RP05 retained-artifact preparation has an explicit `rp05-dev-artifacts`
feature. Its prover, verifier and trace seam reconstruct the exact current
program and checked-in fixture. Canonical fixture/vector identity preflight
has passed and the identity-regeneration marker is cleared for qualification;
production admission remains capability-gated. The final1000 qualification
lane separately passes Rust consumption, actual proof generation, source
verification and both in-process/socket lifecycle checks; the marker alone
would not establish those outcomes.
The qualification example emits source-bound proof pairs and unchanged
transport carriers, not production authority. Its trace alone is not a local
acceptance audit: the development verifier must also accept the same bytes.

September 18 repair candidate: `HGV8RP04` / relation `.v3` replaces the narrow
nullifier secret with an injective five-field encoding and binds the full
seven-field authorization commitment using the existing note words. Address
and ciphertext version 5 carry its authorization extension; old version 4 is
not reinterpreted. The candidate keeps q38, 247 raw rows, 686 total rows and
the existing byte caps below. It is undergoing integration and is not yet
qualified or activated. Prior HGV8RP03 evidence remains historical evidence,
not qualification of this changed relation.

The additive SMZA candidate uses proof profile 9/domain set 5, `HGV8TX03`
native leaves and `SWP8LC03` envelopes over the unchanged, digest-bound
HGV8RP03 relation. It uses 38 DECS queries, 38 fresh LVCS tails per row and
degree-405 DECS masks, retaining full SHA-512, six PIOP openings and the
2^23-point DECS domain. Its source ceilings are 164,113 proof bytes, 169,547
inline-argument bytes and 169,772 complete `PendingAction` bytes. Historical
SMZ9 identities and caps are unchanged. Wallet and native constructors select
only the exact source-capability profile/domain pair, never a caller override
or cross-profile fallback. The actual production capability remains absent:
SMZA implementation and local tests do not establish complete adaptive ZK,
quantum knowledge extraction, lifetime security or release authorization.

Tag-release publication is byte-bound to the attested build outputs. Each platform packages `hegemon-node`, `wallet`, and `walletd` by copying from the same opened file descriptors whose native formats, sizes, and SHA-256 digests match the source release manifest; logical symlinks and reparse points reject, source mutation during inspection or copy rejects, and output files are created exclusively. Every uploaded platform bundle carries a manifest over its exact assets and checksum files. The only job with `contents: write` reopens all downloaded bundles without following symlinks, requires exact file sets and common source provenance, rechecks every asset and checksum, and assembles only those verified bytes for the draft GitHub release. `scripts/check_ci_release_gate_policy.py` parses executable workflow steps and pins this verify/audit/package/upload/download/assemble/publish order, including exact commands and unconditional execution.

Common PrivateSpend release authorization has two phases. The source-owned registry must first bind current G1–G6 evidence and an independent G7 review to the exact relation, finite source closure, mainnet tuple and capability literal under PR205 F1/F4. After the release binaries are produced, each platform must bind their exact `hegemon-node`, `wallet` and `walletd` hashes to an actual 35-gate lifecycle on the new tuple and an independent final review. Freeze this authority metadata before creating the complete artifact manifest; `scripts/check_private_spend_launch_authorization.py` checks that manifest after existing verification and before audit or packaging. An empty registry authorizes no launch. Retained development lifecycle evidence alone cannot authorize the new mainnet tuple; actual deployment remains a separate operator receipt.

The native review fixture uses its initial schema. Its malformed-STARK case recomputes the canonical receipt proof digest after mutating proof bytes, so both verifiers must reach and reject inside SmallWood proof verification rather than obtaining credit from an earlier receipt mismatch. Each receipt-root context embeds the exact full encoded child tx-leaf artifacts, their SHA-256 digests, and their complete transaction contexts. Production and reference root verification independently verify every child artifact before comparing the root leaf statement, witness commitment, and proof identity, so self-described leaf metadata cannot substitute for the artifact being aggregated.

The retained conditional no-counterfeit certificate is scoped to SmallWood circuit V4 with crypto suite Gamma and the `DirectPacked64CompressedLevel5` relation. Lean emits positive V4/Gamma and negative V3/Beta, V2/Beta, and wrong-suite scope vectors, but this is legacy/Poseidon model evidence rather than production proof authority. V2/Beta, V3/Beta, and V4/Gamma decoders remain available for bounded compatibility or research work; the production shielded-transfer manifest authorizes none of them and does not route the inactive V6/Epsilon candidate. Any authorization is a consensus change requiring a coordinated release and exact identity/height policy.

The compact Poseidon2 cutover has a fresh, fail-closed additive transport identity: circuit V8, crypto suite Eta (`7`), shielded family `1`, action `10`, SmallWood backend id `2`, proof profile `6`, and domain set `4`. Its canonical native leaf is `HGV8TX02`: an 88-byte fixed header binds grammar, network, the complete V8/Eta/action/profile tuple, exact field counts, proof length, total leaf length, and the nonzero 48-byte digest owned by the source relation; exactly 120 canonical Goldilocks statement words (960 bytes), seven canonical relation/balance-binding limbs (56 bytes), one exact 2,147-byte ciphertext for each active output in slot order, and one unchanged `SMZ9` proof follow. Before proof verification, the parser recomputes each active ciphertext's conventional BLAKE2b-384 commitment and compares its six canonical limbs with statement words `[32,44)`; inactive slots require both no ciphertext bytes and zero hash limbs. `SWP8LC02` adds only a 32-byte outer header, and canonical SCALE adds four bytes. Pure framing above the proof is 1,140 bytes and maximum two-output non-proof data is 5,434 bytes. The source geometry projects a 122,863-byte SMZ9 proof, a 128,293-byte RPC envelope, a 128,297-byte SCALE inline action under its 131,072-byte cap, and a 128,522-byte complete canonical `PendingAction` under its separate 131,297-byte cap. Two independently randomized v4 rehearsal artifacts measured 122,351 proof bytes with a 128,010-byte full record and 122,735 proof bytes with a 128,394-byte full record. Those measurements are nonauthorizing, height-zero-only, and use a synthetic nonempty note anchor: disabled-stablecoin canonicalization forces `parent_height` and the stablecoin roots to zero, while the anchor cannot be the canonical fresh-launch root. `HGV8RP03` preserves the 686-by-368 geometry but makes disabled mode a canonical pass-through: the proof binds the actual parent height and requires `before_root == after_root == context.current_root`, while inactive stablecoin asset, policy, magnitude, action-intent, counters, authorization, and witness fields stay zero. The native source capability now carries a distinct seven-limb `note_genesis_root` and requires the canonical empty depth-32 Poseidon2 note-tree root for fresh activation. Neither v4 report binds the complete source inventory required by artifact schema v5, and a v5 provenance reseal cannot change their old relation or synthetic anchor or confer authority. Production requires fresh HGV8RP03 proofs with v5 source inventories over the exact two-coinbase-note fixture and a successful positive-value lifecycle. The typed state store and pending-chain planner verify exact leaf/root order and full canonical carrier-byte caps. Native mempool and block policy now admit at most 512 V8 actions, independently enforce the exact 64 MiB aggregate over complete canonical `PendingAction` encodings, and retain the per-record 131,297-byte cap. At each stablecoin root, source-verified `DisabledNoWrite` actions are ordered by canonical action id before at most one `Mint` or `Burn` edge advances the root; only advancing edges participate in cycle detection, and block verification exact-checks the committed order. Each action's note anchor must already occur in the canonical parent block's retained note-root history, so an output cannot be spent until a later mined and synchronized block. Before block overhead, the byte-only screen fits 522 projected-maximum complete records with 20,380 bytes remaining, while the shared runtime limit is 512 V8 actions. Both are throughput controls, not security-history accounting. Parsers cap actual and declared action, envelope, leaf, proof, and activity-derived ciphertext lengths before slicing or allocating; contextual decode additionally compares the network and source relation digest. Historical `HGV8TX01`/`SWP8LC01`/SMZ8/profile-5 bytes remain decode-only and are mutually rejected by the SMZ9 route.

In this document, `HGV8RP03` is shorthand for the eight-byte program magic and
format lineage, not a relation identity. The current relation is the exact
853,429-byte program at SHA-512
`7e50eba07d84433a53a6c85ed2b3efecbeff103ca402bb931831e1598e6c9ab8fa138c9b2f0cb9d21bf2bf044b50d4d057ae0bb12e4def00ec52765245cf9e17`
and relation id
`7e50eba07d84433a53a6c85ed2b3efecbeff103ca402bb931831e1598e6c9ab8fa138c9b2f0cb9d21bf2bf044b50d4d0`.
Any unqualified current-relation shorthand below refers to that digest-bound
program, never to the historical retained program or its proofs.

An inactive, unselected q20/56 `SMC8` candidate measured 119,767 inner proof bytes and 125,201 bytes for the maximum two-output action; its source ceilings are 119,879 and 125,313 bytes. That saves 2,984 bytes at the source worst case while retaining the q20 conditional arithmetic. It has no retained artifact, transport route, manifest, registry selection, or capability change and therefore supplies no production authority.

There is no transparent pool in the V8 monetary model, so `value_balance` must be canonical zero: both its sign and magnitude are zero. The `HGV8RP03` relation repair enforces that equation, and native action projection must redundantly reject any nonzero value before proof verification. The source capability's distinct seven-limb `note_genesis_root` equals the canonical empty depth-32 Poseidon2 note-tree root for fresh activation; a root alone cannot initialize a nonempty append frontier. The selected positive-value source is V8 coinbase action `11`. Its exact public opening and Eta ciphertext commit a native value note through the HGV8RP03 note hash; consensus accepts it only as the unique final miner-local coinbase after activation and rejects it from RPC, relay, and the mempool. This replaces the obsolete zero-value seed lifecycle design, but the action-11 path remains fail closed with the rest of the V8 capability.

The historical retained lifecycle fixture starts from two exact positive action-11 coinbase notes appended at canonical positions zero and one. Two independently randomized maximum-shape two-input/two-output proofs for the pre-repair 852,305-byte HGV8RP03-format program spend that same fixture and have distinct proof hashes and randomness. The second coinbase block is their common parent. The feature-gated ignored native lifecycle test makes the primary spend canonical, reorgs to the independent sibling, then extends and reorgs back to the stored primary branch before restart and fresh announced-block import reverify the original primary proof bytes. A focused cached run on 2026-08-30 passes and checks the actual wallet request builder and native RPC admission, peer route authority and relayed mempool insertion, mining, content-addressed block storage, restart, reorganization, and fresh import while preserving both proof byte strings. These are direct in-process harness APIs: the test does not open HTTP or peer sockets and does not exercise locator/body-chunk synchronization. This closes the deterministic in-process retained integration fixture for that historical relation only. It neither verifies nor binds the current repaired program; later repaired-digest proofs and in-process receipts exist for their separately frozen snapshots (see `docs/crypto/smz9-campaign/repaired-proof-execution.md`). It is not production authority, and the source capability remains absent.

The historical pre-repair HGV8RP03-format proof bundles are under `.agent/artifacts/smallwood-poseidon2-v8/hgv8rp03-84002dce5de2e03a`. Their 852,305-byte relation program has SHA-512 `8477896dc765c3776fefc93bb74fb0c7668a677abdc60697b0c216bc9b4363e46a8b7cadc557dba4a1e4ccdfe572e5b2833879dd465079b12b6044a51a5612c3`. The primary proof is 122,735 bytes with SHA-512 `e3413d889b23d818ad144b2ca6dcacbeaf1a7269fb7c8dc8f0f4ab2eaf3e9983ff7f82a2978583f201d1d6a0ad0f69960070ad884747e64c8b76a40daa8bc522`; its 128,394-byte complete pending action has SHA-512 `032d00f93b675f6316ccb57d776481f0006d61ed7b420aace0a68766c408fe8be150bd640fcc6c7fabbb1f74a538905d05942a41792efea6505949898c882757`. The independent proof is 122,607 bytes with SHA-512 `a99deca70a5150f82df021e2275a11ddf97f24daf6ee1fa3791daceac9e3cd39e78f03c521b62dfdd94b3a3a8a7450ee87d7e0eba33287118c9f8799023e69db`; its 128,266-byte complete pending action has SHA-512 `f523a153996861bfe1fa2dc9a05bf288575b248c85bc72d0336582f7fbf0a1e523add0fb00b8d1f2f68e84a795ef1955541f5ff190f626f6a583532d5e4529ab`. Both artifact-report-v5 bundles bind the same 830-file, 22,338,428-byte release-source-inventory-v2 root `84002dce5de2e03a63ba275d8a7da08ba58804449ad531073b13731aa3ffe25cdedfa116c70ce484b4e062a73b0fb6e6608f53ccf46eb76cb29fe945786b5d8e`, the same statement and historical relation program, and distinct salts and transcript roots. The fixed `.agent/artifacts/smallwood-poseidon2-v8/retained-artifact-manifest.json` pointer is schema `hegemon-smallwood-poseidon2-v8-retained-manifest-v2`; its 13,970 bytes have SHA-512 `6f07e9751f9af6da1710f73b9e1fc689db2a160b357644cf1ba076bcd0b70da5455a4dd30bee8ea71ee64b9df5d2ecbe2f51351a055deb32a4161516d9adbfe3`. It pins exactly 29 allowed, nonaliased payload files totaling 8,261,578 bytes under ordered inventory SHA-512 `869f5039fd77bae43d9b5ebf36a57af44b65a15339f00800b7b067c4904771a56fea96351cab814c1e4ff54d71e021975d14d74ba90195549c88252b7c984d6a`, including byte-identical generator builds and the 4,492-byte cross-proof chain report with SHA-512 `2314370da19055ab8540e8ec2baf645cdbba8eedb1deafca0d1e5a0cee762d8a57c5eb79c800ea9d7723b9598c729cd51af120dcf8d72d2f195545b37b150dfb`. The checker pins that exact manifest digest, runs both frozen cryptographic binaries against both proofs, recomputes the chain report with both binaries, and passes all twenty-three manifest, source, verifier, fixture, carrier, alias, and authority regressions for that snapshot. The still older `hgv8rp03-ad75a8447cf56424` pair predates the PCS and witness-map admissibility repairs and is regression evidence only. Neither retained pair verifies or binds the current 853,429-byte repaired program. The v2 manifest explicitly records no production capability, successor registry entry, authenticated review root, or hermetic release authority. Historical retained bytes and lifecycle integration are measured; fresh repaired-digest retained artifacts and all remaining security, refinement, review, and release gates still control activation.

The retained-v5 inventory and its formerly passing checker result are a
historical source snapshot. The v3 security source changes intentionally leave
the proof and carrier bytes untouched, but the old inventory no longer matches
the live source and therefore supplies no current release receipt.

The repaired `cee3cb81` snapshot now has a separate source-bound local receipt:
two independent 122,543-byte proofs pass the in-process reorg lifecycle and
the actual HTTP/PQ process lifecycle. The latter preserves exact action,
leaf and proof bytes through authenticated relay, mining, deliberately
selected locator/body transfer, clean same-identity restart and fresh-node
sync, with equal canonical state and eight unforced child exits. It does not
test natural oversized-body selection, multi-chunk boundaries, crash recovery
or public-network deployment. The [exact artifacts and claim boundaries](docs/crypto/smz9-campaign/repaired-proof-execution.md#completed-source-frozen-local-carrier-milestone)
remain distinct from production authorization and full security/refinement.

The research-only reverse semantic construction now builds one canonical
43,904-word candidate from the fixed typed witness, including the 647-row
prefix and all 39 stable-tail rows. Its 125 live hash starts are derived from the actual
ordered source schedule and prior permutation results; three zero-start
dummy calls still execute full nonzero traces. All five dense roots, seven
actual sparse reconstruction residuals, all 15,561 raw replication residuals
and 332 generated hash roots are derived, with exact source-coordinate
readbacks. Another 1,920 actual Merkle CSR residuals and 26 stable
selector/inverse/Boolean/radix roots hold on that same candidate. The
next increment adds 64 policy-initial CSR attempts, eight inline roots,
the actual stable multiplication root and all 112 early public/path/asset/
ciphertext roots: 17,552/20,605 CSR attempts and 484/830 nonlinear roots.
The four actual per-asset balance roots bring nonlinear coverage to 488.
Another 496 actual stable-tail and 448 inactive-Merkle-right CSR attempts,
plus 145 actual authorization roots, bring the current forward coverage to
18,496/20,605 CSR attempts and 633/830 nonlinear roots. A further 135 stable,
288 action-intent/dummy-initial and 16 PRF-initial CSR attempts, plus 100
authorization roots, bring current coverage to 18,935/20,605 CSR attempts
and 733/830 nonlinear roots in every lane. Seven additional role-CSR modules
derive all 210 actual family-47 residuals on that same candidate, bringing
coverage to 19,145/20,605 CSR attempts. Ten further authorization modules
close the last 97 nonlinear roots, and the complete indexed theorem covers
all 830 roots in all 64 lanes. The actual complete nonlinear interpreter
now executes the unchanged expression DAG and returns zero at every root
from fixed typed validity alone. Four digest-copy families add 28 actual
CSR attempts. The 21 inline-policy bindings and 171 padding cells add another
192. A further 354 attempts cover dense padding (103), balance/legacy/ciphertext
copies and inactive raw fields (111), authorization initial frames (128),
and inactive/shared input keys (12). Another 290 cover exact note initial
and inactive-preimage equations (216), nullifier initial equations (32),
and public Merkle/nullifier/commitment bindings (42). These derive the actual
three-block note digests, mode-dependent nullifier digests and all 32 Merkle
steps from typed validity. Fifteen stablecoin modules add 332 equations:
112 configuration frames, 128 state-path frames, 32 leaf frames, 32 issuer
frames and 28 public-root/issuer-output bindings. Forward digest proofs
execute all four configuration chunks, the configuration tree and all four
state-path levels. Disabled transitions enforce root equality; enabled
roots and mint-only issuer digests bind the exact typed/public/private words.
Ten range modules add 66 actual range reconstructions and 24 high-limb
padding cells, deriving numeric bounds and odd top bits from typed validity.
Twenty-six further modules derive all 174 remaining numeric equations,
including exact decimal/epoch, time/retirement, product, difference and carry
bindings. Indexed source coverage is now 20,605/20,605. Seven further modules
compose every actual row into complete CSR Option-interpreter execution and
combine it with all 64 nonlinear lanes to derive packed acceptance from
fixed typed validity. Two more modules construct the typed source request
with derived packed admission and actual public-specialized row count, then
instantiate conditional single-request ideal privacy for two valid witnesses
with identical public parameters and continuation. All 28 new theorem roots
pass fresh qualification; the combined 2,511-declaration gate passes with
unchanged wire vectors. This is source-level evidence, not production authority.
The tail uses the same computed hash schedule, with no supplied auxiliary
or hash-final values. Rust execution, canonical binding-byte construction,
real randomness/hash instantiation and independent security/release authority
remain separate obligations. The exact finite
ideal batch law also remains separate from the real randomness provider and
Rust execution. See [construction and sampler boundaries](docs/crypto/smz9-campaign/honest-construction-and-batch-law.md).

Wallet/RPC construction preserves the exact leaf, ciphertext, and proof regions and obtains network/relation context only from `smallwood_poseidon2_production_capability()` after validating its complete identity, activation, profile, domain, genesis-root, and source-digest tuple. The wallet accepts no caller-selected production context or outer nullifier metadata; the incompatible outer 48-byte RPC nullifier list is always empty, while exact seven-limb nullifiers, commitments, and note root are derived from the HGV8 statement. Native admission contextual-decodes the same bytes at the actual next/block height, verifies every supplied V8 leaf in block-carried order with `verify_smallwood_poseidon2_v8_candidate`, and projects no V8 state into historical 48-byte trees. A dedicated typed store persists exact seven-limb note roots, nullifiers, commitments, and stablecoin before/after roots. Mined extension and winning-reorg commits apply its already-verified row plan inside the same sled transaction as the canonical block pointer; peer fork admission builds a read-only typed detach/attach plan from the durable common ancestor, and startup re-verifies every canonical SMZ9 proof from genesis in a scratch typed store before exact durable-row reconciliation. The generic native atomic-commit manifest is explicitly scoped to shared canonical rows and historical 48-byte/index/DA trees; it is not V8 authority. The typed V8 plan has a separate source-verification, compare-and-swap, same-transaction application, and exact readback contract. Relay/mempool group commit verifies every V8 proof and its typed transition at the exact canonical tip, rejects duplicate action ids and seven-limb nullifiers, exact-checks the canonical neutral/advancing root order, and applies the source-owned 512-action, per-record, and 64 MiB aggregate caps; state advance or reorg drops all tip-bound V8 pending entries for source verification and deterministic replanning on rebroadcast. V8 inline ciphertext hashes never own historical ciphertext-index, archive, staged-sidecar removal, or DA-count rows; one explicit predicate preserves those rows only for legacy transfers and coinbase. The sole runtime authority is the complete source-owned capability; the registry still returns `None`, so actions 10 and 11 remain dormant until reviewed release-manifest and retained proof-artifact hashes are real. No boolean, host-only check, cache, receipt, sidecar, lattice commitment, legacy state projection, or historical leaf wrapper can authorize them. V4/Gamma, V5/Delta, V6/Epsilon, V7/Zeta, SMZ1, SMZ2, and SMZ8/profile-5 remain separate historical or prospective identities and receive no conversion into the production candidate. The retained source-verifier lifecycle test now complements the narrow wallet/transport and scripted-state tests: it carries each stored proof unchanged through the actual wallet JSON request builder and native RPC admission, native peer route authority and relayed-mempool API, mining and block persistence, restart, sibling reorganization, re-extension, and fresh announced-block import, while checking the two action-11 source notes and exact state rows. These boundaries use direct in-process harness APIs; HTTP and peer sockets plus locator/body-chunk synchronization remain separate external-network tests. This is a positive deterministic integration receipt for the retained fixture, not production authority or an external-network release receipt. The source capability remains `None`, actions 10 and 11 remain disabled, and activation still requires the reviewed security, refinement, and release evidence gates.

Local RPC and relayed action staging propagate the saturated byte-budget rejection inside invoked staging closures before grouped persistence. The relay/mempool group commit separately applies the predicate to each candidate before adding that candidate to the accepted set, and the later sled transaction persists only the accepted set. Ciphertext upload first parses and prepares individually bounded values; after acquiring the persistence epoch it checks staged-count capacity for each prepared ciphertext before projected insertion, persistence, durability flush, and publication. Staged-proof upload has two distinct pre-preparation guards for projected bytes and staged-count capacity before decoded artifact binding and `prepared_proofs.push`, then rechecks both byte and staged-count capacity under the persistence epoch before projected insertion and all persistence/publication. Grouped pending-action durability likewise calls the flush helper lexically before each corresponding in-memory insertion. The blueprint binds these exact loop-local callers and lexical orders, and focused byte-budget, pre-heavy rejection, mixed-batch atomicity, coalescing, transaction-failure, flush-failure, and durable-restart regressions cover the conditional integration. Because the current static checker deliberately excludes closure-contained calls from direct binding evidence and does not establish closure propagation, loop-to-transaction, cross-loop, or outer batch loop-to-completion control flow, those refinements remain explicit residuals and are not counted as machine-proved dominance or production-proof authority. Graceful shutdown calls the typed database flush before recording completion, but currently logs rather than propagates a flush failure.

The source encoder pins the exact 853,429-byte semantic-relation-v2 program under SHA-512 `7e50eba07d84433a53a6c85ed2b3efecbeff103ca402bb931831e1598e6c9ab8fa138c9b2f0cb9d21bf2bf044b50d4d057ae0bb12e4def00ec52765245cf9e17`; its first 48 bytes, `7e50eba07d84433a53a6c85ed2b3efecbeff103ca402bb931831e1598e6c9ab8fa138c9b2f0cb9d21bf2bf044b50d4d0`, are the current fail-closed candidate relation id. The program retains the eight-byte `HGV8RP03` format magic, but that magic is a lineage marker and does not identify these relation bytes. The frozen source-derived security report at `docs/crypto/smallwood_poseidon2_v8_smz9_source_security_report.json` is 136,119 bytes with SHA-512 `5346d68e30c7ec99d197669679159af777ae7663029e22fc84da8fbf5e353b1829b4f4368b6449510b25bbf1e1022281891a114f51783148e2423c538e0b5110` and records `production_eligible=false`. It charges SHA-512 exposure `Q + 2^24*T`, Poseidon2 exposure `Q + 128*T`, and computes `e_q(T) = bit_length(2^q + 2^24*T)` exactly. `T` is a reviewed protocol-lifetime upper bound on every observed or generated honest proof view, including rejected, orphaned, offline, side-fork, and repeated views. The canonical accepted-proof count `M = 2,097,152` is retained only as arithmetic state and can never stand in for `T`. The report includes the correction-aware opening distribution, the exact `(p-64)_6 - 414*p^5` denominator, and the `813^16/p^16` abort term. The Lean field-XOF abort-ratio certificate is a private `irreducible_def`, not an opaque assumption: its generated equation theorem permits explicit unfolding, and the field proofs expose the exact numerator, denominator, and conservative bound. Concrete SHA-512 and Poseidon2 random-oracle reductions, a reviewed global `T` bound, and the remaining composition premises still block production; no finite canonical-branch counter supplies those missing facts.

The exact program now has a deterministic independent parser and canonical re-encoder. Its generated Lean value contains all 37 geometry words, 56 public descriptors, 830 nonlinear identities and roots, 86 linear families, 125 hash-call descriptors, 8 binding descriptors, 8,271 nonlinear expression nodes, 565 public expression nodes, and 20,605 linear attempts. Rust tests require the source encoder to equal the checked artifact byte for byte. Lean now proves every conjunct of `RelationProgramComponents.Canonical` for this exact value, covering all 20,605 indexed linear attempts, 8,836 expressions, 830 roots, and 1,105 descriptors without premises. Bounded kernel checks compose in a serial import chain; descriptor proofs eliminate the redundant string round trip by a proved equality. The exact 120-word public-layout inverse and the `2^23` shift-388 Goldilocks coset algebra are also proved. The oracle extractor is presently a deterministic candidate inverse: it recovers a supplied degree-at-most-387 polynomial only under full-domain pointwise agreement, but verifier acceptance has not yet been proved to supply that agreement or a sufficient proximity result. Equality of the Lean re-encoding with the pinned binary, the in-Lean program hash binding, accepted-program-to-typed-transaction semantics, and actual Rust execution remain separate release gates.

The honest SMZ9 prover obtains field candidates, its 32-byte salt, and all `2^23` 64-byte DECS tapes through `getrandom::fill`; a provider error aborts proof construction. The typed `CryptoRng + RngCore` tape belongs to the executable whole-view refinement harness, not the honest production path, and its marker traits do not prove uniformity. One shared Rust sampler and the Lean runtime-randomness model now fix canonical Goldilocks rejection, byte layout, and the exact inventory of 12,201 accepted field coins, at least 2,950 successful fills, and at least 536,968,552 source bytes. The companion Lean distribution module constructs a normalized PMF on actual finite terminating rejection traces, proves that each trace has the exact iid-uniform raw-word cylinder mass and that those masses uniquely characterize the law, and derives independent uniform Goldilocks outputs for every finite count, specializing to 12,201. An explicit bijection now allocates these 12,201 outputs to the existing honest algebraic coin structure, proving the mask interleaving, PCS coordinate transposition, inverse laws, and joint uniform distribution. For fixed admissible challenges and fixed secret offsets, the six exact algebraic maps further yield a joint output law independent of those offsets. This does not condition the actual adaptive transcript or prove its challenge/coin dependencies. These are ideal conditional theorems, not a construction of an OS-backed infinite stream or a runtime refinement. Its defined statistical distance covers only the 12,201 field outputs. It does not prove the runtime distributional pushforward, OS entropy quality, independence across concurrent calls, the full salt/tape coin distribution, or the quantum-computational distinguishing bound required for the complete joint runtime coin law. This changes neither the SMZ9 wire nor its 122,863-byte maximum; the retained proofs remain 122,735 and 122,607 bytes. The executable privacy harness also has exact programmable SHA-512 verifier replay and no salt-only oracle program. Its frozen 4,230-byte report has SHA-512 `e89ff29b047d85c6121689c4d298f031141d2dac6452f182d5d8d53cdd4ef7694c8616909ade6be95bcf1b1e06e98dd25b13df79bd7372be9a5af0500fe9015b`. The exact lazy strict-128 ceiling is `18,889,465,930,379,069,227,007` observed views. The algebraic simulator distance is zero under the recorded coin and oracle premises; adaptive programming loss is separate. Four constructor-free external premises remain: refinement from the complete runtime RNG law to ideal coins with a quantum-computational advantage bound, applicability of the adaptive hidden-subtree argument in the QROM, concrete SHA-512 random-oracle and global composition, and an enforceable upper bound on all observed views `T`. The source registry remains empty, the capability is `None`, and the deployed gate rejects the route while any premise is absent.

The September 8 [descriptor-order repair](docs/crypto/smz9-campaign/metadata-order-repair.md)
aligns 45 nonlinear metadata records with the actual per-input/per-output
expression order. Family-local counters continue across interleaved spans.
The executable expression and CSR sections remain byte-identical, but the
whole-program digest changes from `180fca50376f7573` to `7e50eba07d84433a`.
Historical proofs remain bound to their original identity; current-source
vectors and report pins use the corrected identity. No route is activated.

The September 7 [SMZ9 research dossier](docs/crypto/smz9-campaign/README.md)
further limits the favorable accounting above. The checked `p^-5` DECS lemma
bounds a fixed full-domain oracle event, not an accumulated completion selected
after the challenge matrix. A fixed-source counterexample proves that the
broader selected-support event exceeds that bound. The published SmallWood
support-family expression `choose(2^23,389)/p^5` is provably greater than one,
so it supplies no useful replacement certificate at this profile. A new
source-specific extraction/proximity theorem is required; the existing
288/157/136-bit arithmetic screens are not accepted-proof security bounds.
The new source-shaped LVCS triangular law proves the local 240/2,560-word
feedback pattern only with fixed public context, an admissibility-certified
selector and ideal fresh coins. It neither refines runtime error behavior nor
discharges earlier commitment feedback or the whole quantum privacy hybrid.
No wire, relation, capability or production policy changes follow from these
research results, and they are not a demonstrated transaction forgery.

The joint-event follow-up proves sampled acceptance for the fixed two-monomial
source, with arbitrary matrix-dependent responses followed by twenty fresh
uniform openings. Concrete Vandermonde/quotient bindings and the adaptive
current-coset high-rank count are also checked. A specified finite-list scan has
a joint exact-20 recovery bound when a fixed polynomial patch cover is supplied;
general low-local-rank recovery and witness-semantic extraction remain open.
On privacy, an exact
honest-order change of variables now derives the required LVCS-tail freshness
inside the independently randomized-leaf hybrid and retains the correlated final
oracle overlay. The first ideal-QROM transition into that hybrid now has an
explicit reduction to published adaptive reprogramming. Its source-shaped
input mass and physical query/domain decomposition are proved in Lean, not the
external distance theorem. The initial transition charges all `T*2^23` leaf
events and their answer reads; the separate twenty-leaf lazy screen below
does not pay that cost. Final hidden-leaf removal, concrete SHA-512/RNG and
runtime refinement, complete witness privacy and global accounting remain open.
See the dossier's latest piecewise-recovery and hidden-leaf reports.

The complete-security continuation corrects source-model mismatches without
changing the protocol. The actual PCS mask subtraction goes into the next
column; the historical same-column PCS map and its composed laws cannot be
credited as the runtime map. The new eager-privacy module proves the correct
240-coordinate map, the joint 3,105/1,940 PIOP/DECS mask inverse, and the
chronological remaining-view law including its late-selector failure branch.
The physical hidden-patch module proves a full-raw-oracle operational bound
`4q/2^256` for fresh independent unopened tapes, with all continuation queries
counted and no leaf-count multiplier. Its use inside the full adaptive privacy
experiment remains an integration obligation. These results do not certify the
compact simulator or the frozen report's claimed zero algebraic distance.

The fixed semantic specification now uses the source's reserved balance asset
`u64::MAX mod p = 4294967294`, not `p-1`. Semantic adequacy is required on the
frontend-admitted, exactly encoded public-statement domain: raw packed
equations do not enforce every inactive public padding rule. The full-witness
canonical relowering helper is called by the honest compiler, not by the
sampled-opening proof verifier. New universal interpreter, zero-coordinate,
Boolean and radix-4 lemmas derive private constraints from arbitrary accepted
assignments. The total typed projection now has source-derived complete
canonical-witness and per-asset integer-balance proofs; hash, authorization,
and enabled stable-transition semantics remain separate obligations. The
transaction-PRF selector in the semantic target also follows the actual
first-active-input rule, including the admitted input-1-only shape and the
four-zero no-input branch; it no longer always selects inactive input zero.
The approval target also explicitly binds the changed policy slot to the
transaction signer's five-word tag, as the existing membership constraints do.
These are source-faithful specification corrections, not protocol changes. See
[the complete-security plan](.agent/SMZ9_COMPLETE_SECURITY_EXECPLAN.md) and the
dossier for the remaining numerical recovery, extraction and semantic proofs.

The lazy programming screen derives `leaf <= 20` and
`leaf + internal <= 372` from the executable compact path. Its weighted upper
bound charges caps of 21 leaf-plus-final 512-bit events and 352 internal
1024-bit events per view. This loss-maximizing envelope is sound without
claiming that a single path attains both caps.

The dedicated Lean V8 refinement surface is deliberately narrower than activation authority: it fixes the width-16 kernel, 125-live/128-evaluated-call schedule, 364 hash rows, 332 hash identities, 686 relation rows, and 368-column proof geometry. The HGV8RP03 executable compiler has exactly 830 nonlinear identities and statement-specialized linear counts from 19,935 through 20,509; the engine polynomial/gamma width uses 20,509, while a bound that unions both identity families uses 21,339. The verifier adapter stores a private CSR type constructed only by specializing the relation-id-bound public expression program, and its nonlinear acceptance executes the bound expression DAG in every one of the 64 packed lanes. All sixteen masks and authorization modes are covered at the source-semantics boundary. Verified extraction from Rust and an in-Lean RFC 7693 BLAKE2b-384 implementation remain open, so this is not compiler or machine-code equivalence and cannot confer production authority.

The operator `hegemon-node` binary is native. It starts a fresh native chain, persists native block and shielded-state metadata in `sled`, mines PoW development blocks, syncs blocks and self-contained user pending actions over the Hegemon PQ service, and serves the current wallet/app/script JSON-RPC method names over HTTP. Peer action relay is deliberately limited to user-submitted actions that can pass the same durable mempool validation as local RPC submission. Local coinbase rewards remain miner-local block-template material; recursive candidate submissions are retired and are never selected for new blocks.

The Bitcoin-ASIC follow-up selects a distinct native rules hash and fresh genesis
domain, `hegemon-native-genesis-bitcoin80-v1`; databases from the former V2 era
reject before mutation. The complete 713-byte canonical V2 metadata still binds
the transaction, state, DA, reward and history commitments through its BLAKE3
prehash. That prehash and a 28-byte extra nonce enter a serialized mining-only
coinbase transaction whose SHA256d digest is the Merkle root of an ordinary
80-byte Bitcoin-shaped header. The final four-byte nonce is at offset 76;
the reversed raw SHA256d digest is compared with the existing big-endian target.
Legacy-rule light-client hashing remains unchanged. This changes PoW authority,
not transaction proof bytes, issuance rules or actual reward actions.

The ASIC era uses positive, canonical Bitcoin compact targets, capped at
`0x207fffff`. Its native schedule normalizes the historical unsigned retarget
result before every template/import/sync/replay comparison. Historical target
codecs and schedule vectors remain unchanged; they do not certify the new
normalization wrapper.

CPU miners and external solutions use the same consensus helper. Unsafe mining
RPCs retain exact prepared block contents in at most 64 jobs for 120 seconds,
bind them to the parent and pending-action generation, and recompute submitted
work before normal import. A bounded authenticated Stratum V1 adapter supplies
24-byte extranonce1 plus four-byte extranonce2; version and time rolling are
disabled. This is software support for stock Bitcoin work, not measured ASIC
throughput or a hardware acceptance claim. The operator flow and coordinated
testnet-reset boundary are in [Bitcoin ASIC mining](docs/mining/BITCOIN_ASIC_MINING.md).

The CPU mining loop refreshes and checks synchronization readiness inside its
blocking import worker after acquiring the shared import permit, immediately
before importing solved work. A closed gate discards that solution and releases
the permit. This prevents a solution queued before unresolved fork discovery
from using a readiness decision made before the permit wait or worker dispatch.
Readiness remains an operational mining policy; the unchanged import path still
checks the parent, proof of work and all consensus admission rules. The check is
not an atomic exclusion between a later gate transition and durable commit.

Native sync control requests use nonblocking admission to the bounded outbound
protocol queue. A local capacity failure moves only the exact admitted range
request from `InFlight` to the existing nonauthorizing `Paced` state, preserving
its age, target and recovery context; ordinary pacing and expiry still apply.
An unsent body request returns its existing item to the waiting queue and
releases only its matching, unprogressed reassembly reservation. Neither path
consumes a network timeout retry or invalidates the peer for local pressure.
The receive loop owns at most one blocking best-announcement preparation task
and polls its completion alongside messages, import completions and timers.
With `HEGEMON_IMMEDIATE_FORWARD=1`, a successful peer import that advances
the canonical tip can also wake this task. Events arriving during preparation
coalesce. The sender offers a small block inline or a large block by its
existing exact locator. The two-second timer retains its usual inline or
height/hash announcement and provides recovery after a missed send.
Publication rechecks the exact current tip and observed catch-up gate without
waiting for the canonical-state writer. Import ownership and byte reservations
remain held until the actual import worker completes. Exact already-stored
announcements check the stored-row decoder before canonical-state snapshot
cloning, retaining the later lookup for concurrent insertion races.

Native P2P uses authenticated TCP sessions and bounded address coordination. Public seeds introduce peers during startup and recovery. After establishing eight stable outbound routes on distinct non-seed IPs, a node releases its public seed sessions. It resumes bootstrap below four routes. Explicit imports, relay links and local rehearsal tunnels retain their configured roles. The node consults its saved contacts first and refreshes operator-configured DNS names independently of the ordinary dial loop. Neither a seed nor a DNS answer decides chain validity.

A full listener has a separate allowance of 32 simultaneous authenticated discovery connections. Each can answer one small address request from recent outbound successes and then closes. These connections never occupy live peer slots and never dispatch ordinary node traffic. Ordinary and overflow referrals both require outbound authentication. Unverified suggestions stay local in a separate, short-lived pool. Successful contacts, continuous connection time, distinct IPs and subnet diversity inform selection. The existing handshake, message types and wire encoding are unchanged. Address exchange alone cannot prove continued reachability or independent ownership.

A wildcard listener may register an unspecified address as a port hint. The receiver uses only the authenticated transport's source IP and the advertised listening port. It never substitutes the inbound ephemeral port. The reconnect pool holds at most 1,024 previously reached endpoints. The separate suggestion pool holds 256 entries with limits per peer, IP and subnet. A successful callback to a registered listener can prove reachability while preserving an existing inbound session. Learned attempts rotate across the pool, with endpoint and IP backoff and one in-flight attempt per IP. Public listeners still require a firewall rule or port forwarding. The native launcher does not configure routers, provide a DHT or relay application data. See METHODS for timing, filtering and reproduction.

The compatibility contract is JSON-RPC, not legacy storage layout or third-party chain dashboard behavior. Walletd, Electron, smoke scripts, and mining scripts should keep using `hegemon_*`, `da_*`, `archive_*`, `block_*`, plus the narrow compatibility `chain_*`, `system_*`, `state_*`, and `author_pendingExtrinsics` calls. Native state starts from a fresh genesis; no legacy database migration is part of the design. The 0.10 native binary is launched by profile and environment, not by the deleted 0.9/Substrate JSON chain-spec files. Public testnet migration to 0.10 is therefore a planned genesis restart with a versioned release artifact under `config/testnet/`, while private devnets use `--dev` plus their own base path.

Native devnet launch difficulty is a bootstrap parameter, not a formal liveness claim. `--dev` starts from the shared `GENESIS_BITS` target of about 1,000,000 expected hashes per block so a fresh CPU-mined seed plus joining node can produce blocks before the retarget schedule moves toward the 60-second protocol target. The native miner searches batched disjoint nonce ranges per configured worker and reports hash rate from attempted hashes, so thread count alone is not release evidence; the live gate must measure actual H/s, block timestamps, peer count, pending-pool state, and retarget behavior. Release and deployment validation must run the executable native devnet liveness gate (`scripts/test-node.sh devnet-liveness` or the equivalent live two-node check) because the Lean/vector PoW surfaces intentionally do not prove miner seal-search liveness, network convergence, or real host hash-rate assumptions.

The release native node intentionally does not embed classical TLS stacks. Its HTTP/WebSocket RPC listeners are plaintext interfaces for loopback or an explicitly trusted operator control plane; deployments that need remote administrative access must put that access behind a separate PQ-safe transport or host-level control, not in-process rustls/OpenSSL code. The wallet and walletd release binaries follow the same PQ-only boundary: their native RPC client accepts `http://` and `ws://` endpoints and rejects `https://`/`wss://` so release artifacts do not link rustls, webpki, or ring. The PQ transport handshakes authenticate identity with ML-DSA but use signed per-session ML-KEM public keys for encapsulation, so a later compromise of a node's long-term KEM identity material does not retroactively decapsulate recorded transport handshakes; ML-KEM, ML-DSA, AEAD, KDF, parser/wire, and OS RNG quality remain explicit primitive/system assumptions.


#### Public-submit RPC access (v0.11.3 candidate)

The product release label advances to `0.11.3`, while internal Cargo package
versions and Cargo.lock stay unchanged: the lock's exact bytes are a PrivateSpend
`relation_digest` input. A package-version bump that changes that input is a
proof-identity change, outside this RPC-policy release. Candidate preparation
checks the frozen lock hash and internal versions explicitly.

An operator may explicitly select `--rpc-methods=public-submit` and, separately,
`--rpc-external`. This policy adds only `hegemon_submitAction` to the available
safe catalog; capability and feature gates still constrain registered discovery
and dispatch. Discovery omits disabled compatibility stubs while preserving
their direct-call refusal payloads. The common PrivateSpend action (shielded family 1/action 15) is the
public submission route. Its ordinary, HTLC, policy and treasury witness rules
remain hidden inside the unchanged proof; all supported spending rules retain
their existing checks. No unrelated explicit action family, DA staging upload,
mining control or topology method becomes public. The existing default/auto,
safe, local unsafe and pool policies remain distinct.

Public service admission uses transport IP, with IPv4-mapped IPv6 normalization.
All forwarding headers are ignored and loopback requests on this listener remain
public. Finite client state expires when idle. Per-client request and submission
windows, bounded public request workers, a small batch limit, response-byte cap
and zero-wait submission capacity bound admitted work before expensive
verification. The general rate charge occurs before parsing each HTTP attempt,
including malformed/oversized/time-out bodies, and once per additional batch
item; GET requests count too. Public proof workers own separate permits rather
than taking the reserved local lane. A permit remains owned until blocking work
completes even when its HTTP client disconnects. Public request reservations
also cover response-body retention until consumption or drop, with 16 KiB frames;
socket counts, OS buffers and remote acknowledgement remain outside that bound.
There is no permit wait queue, but admitted work may await scheduling or locks. This bounds outstanding work; it is not a hard
CPU-time or local-latency guarantee. Existing peer/local/mining protections,
canonical proof checks, caches and mempool bounds remain in force.

The wallet keeps keys, scanning, decryption, witnesses and proving local, and
submits the existing self-contained inline action/proof bytes. Sidecar clients
need an inline-compatible submission path. Exactly configured browser CORS
controls browser access and is not authentication. An RPC operator can observe
connection/submission metadata and supply untrusted chain information; this
feature grants neither light-client integrity nor network anonymity. A lost
response leaves the spend uncertain and never justifies automatically releasing
its inputs or constructing a replacement. See [the public wallet guide](docs/PUBLIC_SUBMIT_WALLET_INTEGRATION.md)
for limits and [the candidate checklist](docs/releases/v0.11.3.md) for qualification.

The desktop app treats its managed local node as that trusted loopback control plane. A managed node that binds RPC only to `127.0.0.1` starts with `--rpc-methods unsafe` so wallet transaction submission can reach `hegemon_submitAction`; any externally exposed managed RPC listener is forced back to `--rpc-methods safe`. Direct non-loopback wallet RPC remains outside the app's trusted default path: desktop wallet operations accept localhost endpoints only, and remote network participation is reached by running a local P2P relay node that shares the approved seeds. The Console preserves expected remote socket closures as warning-level retry diagnostics, including compatibility classification for older node log wording, while unexpected transport and protocol failures remain error-level and contribute to the red error badge. The Electron shell is part of this boundary: production windows run with context isolation, no renderer Node integration, renderer sandboxing, no webviews/popups/navigation escapes, and no runtime permission grants. Privileged desktop actions such as clipboard writes are exposed only through typed preload IPC into the main process, not through browser permission-gated renderer APIs.

The release PQ-binary audit gate is theorem-backed at the policy layer: Lean-generated vectors check that source, dependency, and linked-binary forbidden-primitive scan results accept only when all three are clean and reject with deterministic precedence otherwise. The live `scripts/security-audit.sh` scanner remains the evidence producer for the actual source tree, `Cargo.lock`, and release `hegemon-node`, `wallet`, and `walletd` artifacts, so scanner-pattern completeness stays an explicit review obligation. CI/release workflow wiring has a mechanized core plus concrete workflow checks: the generated Lean vectors cover the modeled dependency facts, while `scripts/check_ci_release_gate_policy.py` requires the PR/main `dependency-audit` job to run the explicit dependency-audit waiver gate; requires `release-build` to depend on dependency-audit, formal-core, formal-crypto isolation, complete formal-crypto, security-adversarial, and native-backend-security; requires the complete formal-crypto job to run the exact Lean-generated proof-wire regression against the production parser/active-artifact verifier; and requires `security-audit.sh --require-binary` across all release binaries. The checker also requires the app/no-SSH lane to run the app UI guard before the expensive no-SSH workflow, and requires tag-release platform builds to remain behind the security-gates job, app/no-SSH lane, full formal-crypto and parser-refinement gates, binary audit, native backend review-package verification, and native backend release-posture gate. Desktop macOS production releases additionally use the fail-closed `hegemon-app` production packaging path, which refuses to package without Apple notarization credentials instead of silently shipping an ad-hoc signed release.

The sync/import scheduling repair has a separate exact source-successor binding. Its additive checker pins the unchanged v0.11 successor checker and specializes only the reviewed node postimages, added modules and source receipt scope. It inherits the complete predecessor inventory, Cargo/network identity checks, current-binary proof replay and final artifact checks. The old configuration and historical receipts retain their original attribution. The production body-request retry helper uses an ordinary file module under `node/src/native/service/`, so the unchanged formal module traversal binds its source directly. A separate formatting wrapper pins the old formatting policy and preserves its inherited debt while requiring clean new modules. These source and formatting bindings do not confer live deployment authority.

The dependency audit waiver gate is theorem-backed at the policy layer too: Lean-generated vectors check that cargo-audit findings are accepted only when every waiver is well formed, unexpired, carries owner/tracking/reason/review/remediation metadata, matches advisory id, package, version, and finding kind exactly, and is used by a live cargo-audit finding. Accepted-waiver theorem projections expose each metadata flag plus a live finding witness with exact advisory/package/version/kind equality, and accepted-finding projections expose an explicit current reviewed waiver witness for every finding, so downstream release certificates consume concrete waiver accounting rather than a broad accepted bit. `scripts/dependency-audit-gate.sh` remains the evidence producer for the live cargo-audit JSON and additionally rejects waiver files missing concrete owner, review-date, remediation, or DEP-format tracking metadata, so advisory database completeness and upstream advisory quality stay external release assumptions.

For v0.11.5, the four exact advisory exceptions for the proof-bound lock additionally require a fail-closed packaged dependency graph check. The guard resolves normal and build dependencies for all four supported target triples and the three exact package/feature selections in the packaging script, rejects every affected Quinn or Rustix crate, and authenticates the lock, packaging commands and relevant manifests. Failed resolution or source drift blocks acceptance. These expiring exceptions describe nonreachability in packaged binaries, not upstream remediation or development/test graph safety; every other finding retains the existing exact current waiver requirement.

The release posture certificate composes the dependency-audit waiver gate, CI release gate, PQ-binary audit gate, and native backend review posture gate into one Lean release-review surface. Accepted-mode release now has a stricter production certificate that requires accepted native-backend preconditions while carrying explicit dependency-waiver metadata fields, current review/expiry facts, live waiver exactness, dependency-audit CI binding, and PQ-scan facts, so candidate-under-review posture cannot silently become production crypto. It is a policy proof over checked-in release artifacts and live scanner outputs, not a claim that advisory feeds, binary scanners, or the native lattice backend's cryptographic reduction are complete.

The highest-standard formal-verification closure is represented by `Hegemon.Release.HighestStandardCompletionCertificate`. That certificate reaches 100% formal-surface coverage only by requiring the internal theorem bundle and the production release gate together with explicit external-assumption fields for primitive cryptography, proof-system soundness, zero-knowledge simulation, ciphertext confidentiality, external bridge proof soundness, parser/hash/storage/DA/native-node equivalence, release infrastructure, and performance preservation. Surface coverage is not assumption discharge: `config/highest-standard-formal-verification-matrix.json` separately reports mechanized assumption closure, currently `10 / 20` tracks (`50.0%`). The formal-core checker pins the exact 20-track denominator and all 26 theorem identities credited across the ten closed tracks, requires every credited theorem in the formal claims ledger, and makes the public active-goal command run a standalone trusted axiom auditor before it emits a passing result. That auditor imports compiled `Hegemon` constants at runtime without contributor plugins or environment extensions and calls Lean's `collectAxioms` API directly, so imported command elaborators cannot forge diagnostic text; compound native arithmetic tracks enumerate their complete reducer, bounded-preimage, entropy/composition, dimension, digit, and Euclidean theorem sets rather than one representative theorem. An independent Rust ratchet first runs `lake build Hegemon` under the pinned Lean toolchain, then asks that toolchain for every credited theorem's fully elaborated `pp.all` type and checks a domain-separated BLAKE3 digest of the toolchain, fixed query, and proposition report. The explicit build prerequisite makes the ratchet reproducible from a clean checkout instead of depending on pre-existing `.olean` files. Same-name proposition drift therefore fails even when a contributor renews editable metadata. A second Rust-held BLAKE3 ratchet rejects formal-tree symlinks and pins every `formal/lean/**/*.lean` path and byte, so changes to referenced model definitions or proof bodies also require a visible Rust policy update even when theorem types are unchanged. The active-goal ledger repeats that complete-source digest as checked release evidence. Source-text theorem matching and source-tree hashing remain provenance and drift controls rather than proof-system authorization. This is the design boundary: Hegemon's internal validity and production-binding surfaces are machine-checked, while external hardness and infrastructure assumptions are named prerequisites rather than hidden proof claims.

The intended SmallWood semantic target is explicit in `Hegemon.Transaction.SmallWoodSemanticClosure`: exact active input and output note openings share one balance witness, output commitments use the canonical 18-field note preimage, materialized balance-slot assets bind to the public shape, and the combined facts imply `AcceptedTransactionRelation`. That target still uses a legacy `Nat`/mock-Merkle semantic model and is not definitionally the compiled Goldilocks/Poseidon2 V4 relation. `Hegemon.Transaction.SmallWoodProductionConstraintRefinement` proves exact generated-map evaluation implies named V4 AIR equation families over the 78-field public statement, but reaches the canonical target only under `ProductionSmallWoodCanonicalSemanticRefinementAssumption`, which carries the missing same-witness projection/refinement. The retained V4 output-security bundle assumes deployed constraint-to-digest refinement and universal accepted-output injectivity. The latter is not computational collision resistance, and the no-counterfeit wrappers that consume it are withdrawn from security credit. The replacement pair-specific output reduction produces value/asset agreement or an explicit hash-collision certificate, retaining digest correspondence as a premise. The V4 prover, verifier, and formal map API enforce a compiled 16-mask runtime contract over their legacy relation. `HegemonCrypto.SmallWood.ProductionAcceptanceClosure` accepts a caller-supplied modeled-verifier evidence record, while `SmallWoodCmsQrom` proves an ideal logical-oracle failure bound. `HegemonCrypto.SmallWood.ProductionSupplyChain` retains an archived block-supply implication under caller-supplied extraction success, semantic refinement and the old output-security bundle; it is not credited security evidence. No theorem maps arbitrary compiled-Rust acceptance or the deployed SHA-512 transcript into those premises. A type-indexed security-authority API has no deployed-end-to-end constructor, and the formal claim ledger therefore marks this chain conditional and not production-authorized. The retained verifier profile remains a generated cross-language V4 contract; it does not describe V6.

The retained SmallWood wire rejects non-canonical Goldilocks words, malformed compact shapes, empty authentication paths, trailing bytes, and non-canonical transaction-proof wrappers. Prover field elements use rejection sampling rather than modular reduction, and the verifier enforces a unique first valid Fiat--Shamir nonce. Its native transaction-leaf checks bind the legacy statement, balance tag, anchor, and proof wrapper and remain useful regression evidence. They do not authorize V4/Gamma or implement the SWV6 grammar. `ReceiptRoot` has no production verifier registration and survives only in test/research code. Changing any historical authorization is a consensus change and requires an explicit coordinated release/checkpoint plan.

`formal/crypto` is an isolated research formalization for CCS, canonical proof bytes, exact SHA-512 counter-mode sampling, finite compressed-oracle quantum semantics, extraction, and a conditional proof-to-block-supply chain. Its kernel gate rejects unapproved axioms and audits selected theorem roots. CI and tag release require both its isolation gate and complete build/axiom gate, followed by the generated proof-wire parser regression and the exact production-verifier evidence regression. These checks establish internal consistency and finite conformance; they do not construct the Lean evidence record for every compiled execution, compose the ideal logical-QROM failure bound into native acceptance, or quantify deployed SHA-512 instantiation loss. Primitive cryptanalysis, arbitrary Rust/compiler/machine correctness, QROM zero knowledge, global unlinkability, storage durability, and data availability remain named assumptions. Until the implementation and probability bridges are discharged, this package carries no deployed-end-to-end security authority. The tag workflow independently runs `check_smallwood_production_authorization.py` before any release packaging. That gate requires the deployed critical-path claim to be production-eligible, every authority boolean to be true, and a concrete post-quantum security floor of at least 128 bits; the current conditional claim deliberately fails it, so research proof success cannot publish production binaries.

The formal essence is now centralized in `Hegemon.Essence.Core`. That Lean module is the small semantic target future proof work should refine toward: `LedgerState`, `Action`, `Block`, `ObserverView`, and `Transition`; derived nullifier/replay uniqueness rather than duplicated transition fields; authorization witnesses instead of boolean admission flags; per-asset balances and conservation; receipt-bound bridge replay metadata; local privacy projection plus explicit timing/topology/miner-ordering/global privacy assumptions; and one exact-byte production-path refinement relation for parser -> admitted action -> replay -> storage -> publication, including fail-closed rejected paths. Canonical essence terms, encodings, and the goal percentage are emitted from that same Lean source by `gen_essence_core_vectors` and checked by `scripts/check_essence_core_vectors.py`. Primitive crypto, deployed proof-system soundness, DA retention, storage durability, local zero-knowledge, and global traffic-analysis privacy remain named assumptions rather than being folded into the core theorem.

The active Codex goal progress measure is a checked release artifact, not chat bookkeeping. `config/active-goal-progress.json` records the goal id, the stable status and timestamp at which that measurement was taken, the fixed highest-standard property set, the measured formal-surface percentage, and a deterministic digest of every tracked Lean source file. `scripts/hegemon_formal_core` independently recomputes both weighted surface coverage and equal-count mechanized assumption closure from the fixed `config/highest-standard-formal-verification-matrix.json`, requires the closure inventory to match its fixed track/status/theorem policy, requires every closed theorem in `config/formal-security-claims.json`, verifies the complete Lean source-tree digest, requires all completed rows to carry evidence plus explicit external assumptions, and requires every open mechanized track to name concrete remaining work. Before returning `passed: true`, the public active-goal command runs `scripts/check_lean_claim_axioms.py`, which asks the standalone runtime-environment auditor for the claims-and-closure theorem union and applies the existing axiom-waiver policy. `scripts/check_formal_core.sh` runs the same Lean gate independently as part of the aggregate release check. Blueprint target-review records remain `needs_review` until an independent reviewer decides them; their source-bound digests detect drift but are not signatures or substitutes for review. A Rust module review surface parses file-module declarations, recursively hashes the unique ordinary `name.rs` or `name/mod.rs` source selected for each production module, excludes only exact `#[cfg(test)]` modules, and rejects `include!` source injection plus `path`, `cfg_attr`, and other production `cfg` selection rather than guessing compiler state. Semantic binding analysis consumes that same inventory, so compiler-selected source cannot sit outside the review digest.

Residual assumptions are now classified by `Hegemon.Release.AssumptionClosureRoadmap` and `.agent/RESIDUAL_ASSUMPTION_CLOSURE_EXECPLAN.md`. Parser internals, complete native-node refinement, deployed proof/AIR equivalence, and positive bridge mint verification are not acceptable permanent assumptions; they are mechanized-refinement tracks that must shrink through Lean specs, generated vectors, and Rust gates. Primitive PQ/hashing/STARK/ciphertext/RNG hardness and native lattice backend cryptographic review remain named cryptographic assumptions. DA retention, storage/fsync behavior, global privacy against timing/topology/miner-order observers, release-infrastructure enforcement, scanner completeness, and performance preservation are system-model assumptions and must be handled with fail-closed gates, monitoring, and explicit evidence. `Hegemon.Release.SystemModelAssumptionGate` and `config/system-model-assumption-gates.json` make those system-model gates release-blocking in formal-core.

The native backend reference-vector gate is theorem-backed at the review-policy layer: Lean-generated vectors check that the checked-in bundle is accepted only while the backend is explicitly `candidate_under_review` / `structural_candidate`, its security-floor metadata does not undercut the claim, required valid/invalid tx-leaf and receipt-root cases are present, case names are unique, kinds are supported, and negative cases carry expected-error evidence. The package verifier additionally requires the exact ordered 11-case reference and production result identities, all cases passing with the intended valid/invalid polarity, and the exact three non-vacuous reduced-cryptanalysis searches with their fixed dimensions and positive candidate counts. Fresh package regeneration compares the complete stable transaction context and every receipt-root leaf's stable receipt identity while normalizing proof-randomized statement, proof, and commitment values; both the production and independent reference verifiers bind each full leaf receipt back to its encoded statement digest before accepting the root context. The separate release-posture gate is theorem-backed too: Lean-generated vectors pin default candidate acceptance, candidate rejection on wrong posture or completed external review, accepted-mode acceptance, and accepted-mode rejection on missing or malformed external acceptance evidence. `native-backend-ref` remains the independent byte-level verifier for the actual artifacts, and these policy proofs do not certify the native lattice backend's cryptographic soundness.

`Hegemon.Native.NativeBackendAlgebra` now checks the active challenge reducer range, nonzero challenge-polynomial construction, exact `312`-bit tuple and `305`-bit composed arithmetic, ring/message dimensions, Euclidean bounds, Goldilocks coefficient canonicalization, bounded digit differences, and deterministic fold-data uniqueness. Lean-generated edge vectors compare those constants and operations with the production Rust backend. Finite-field irreducibility and the resulting low-degree-unit discharge, the collision-to-BK-MSIS reduction and coefficient flattening, random-oracle modeling, estimator validity, external cryptanalysis, and any CCS proof-of-knowledge claim remain explicit open work; the backend stays `candidate_under_review`.

Native RPC admission is represented separately in Lean: generated vectors check `--rpc-methods` safe/pool/unsafe/public-submit and auto/default resolution, safe-policy rejection and method-list hiding for unsafe RPC methods, including bridge-witness export and topology/debug methods (`hegemon_exportBridgeWitness`, `system_peers`, `hegemon_peerList`, `hegemon_peerGraph`), timestamp range caps, raw and decoded base64/hex byte caps, and JSON-RPC batch-size caps against the production native RPC helpers and handler. Safe `hegemon_nodeConfig` is intentionally redacted to chain identity and method-policy fields; local paths, listen addresses, bootstrap nodes, PQ verbosity, and peer limits remain unsafe local/operator details. Blueprint bindings and regressions additionally cover selected implementation-equivalence wiring for block-row materialization, timestamp rows, wallet archive rows, and fail-closed start-mining thread parsing. The wallet ciphertext archive publication path now has its own Lean/vector boundary: native RPC rejects archive gaps and rows at or beyond the current commitment `leaf_count` before exposing observer-visible ciphertext metadata. Network resource admission now also has a peer-store capacity slice: Lean-generated vectors check that production peer retention stays bounded by `max_entries`, keeps the recency-prefix subset, and drops the overflow recency suffix; startup peer-store load now applies the same cap before P2P service imports loaded addresses. This proof does not prove RPC authentication, host firewall posture, plaintext control-plane safety, JSON parser correctness, full handler semantics, mining liveness, peer honesty, network liveness, sled value authenticity, or complete native-node equivalence.

Bridge witness export is classified with the unsafe RPC family even though its backscan is bounded: it materializes bridge proof and topology-adjacent state and therefore belongs on the explicit local/operator method policy rather than the default safe list. The P2P address/punch coordination and native sync request-rate metadata maps are also bounded before insertion and pruned on disconnect/TTL. Lean-generated sync and network queue-resource vectors now include rate-limit-state cardinality cases checked against the same production cap helpers used by the runtime pruning code.

Steady native catch-up pagination mirrors response serving's per-peer admission budget. Because a broadcast destination is unknowable at send time, its first authorized normal or chunk-fallback response conservatively charges the winning responder's client window at response completion before pagination becomes directed. After four requests inside the ten-second window, the next page is held for a full ten seconds measured from the pacing decision (which follows completion of page four), then the existing two-second scheduler dispatches it. The paced page retains its original timestamp and remains subject to the ordinary twenty-second unverified-target expiry, so repeated announcements cannot refresh a target-pinning lease. A requester restart can still encounter one bounded silent server rejection before its local window history converges.

Native codec admission is represented separately in Lean and formal-core. In addition to exact bounded sync, SCALE, bincode, block-action, and resource-cap admission predicates, the native metadata load strategy is theorem- and vector-checked as current identity-free `NativeBlockMeta` exact bincode only, explicit identification and rejection of retired identity-bearing V2, signed V1, and unsigned V1 encodings, and fail-closed rejection of every non-current encoding, including trailing-byte cases. The same metadata trust boundary now has an independent mutation-oracle gate: production exact decode must match a bincode fixint oracle that separately checks budget admission, full consumption, and canonical re-serialization for valid current metadata plus legacy unsigned encodings and trailing, truncated, noisy, oversized, action-overrun, and payload-overrun byte cases; focused regressions separately require explicit rejection of identity-bearing V2 and signed V1 encodings. The concrete `PendingAction` SCALE wire grammar now has Lean-generated raw-byte vectors checked against production `PendingAction::encode` and `decode_scale_exact::<PendingAction>` for no-candidate actions and historical recursive-block and bounded receipt-root `CandidateArtifact::Some` wire lanes, where the fixtures bind live `submit_candidate_artifact` route payload bytes plus the duplicated `candidate_artifact` field. Candidate-artifact admission also requires the route `public_args` to exact-decode as `SubmitCandidateArtifactArgs` and equal the duplicated artifact before deeper artifact validation; the standalone `CandidateArtifactScaleWire` Lean/vector gate now checks representative raw `CandidateArtifact` / `SubmitCandidateArtifactArgs` SCALE bytes, including recursive-block-v2, receipt-root, custom proof-kind, trailing, truncated, invalid enum, noncanonical compact-prefix, recursive proof overrun, and receipt-count overrun cases, against production exact decode. The coinbase, inline-transfer, sidecar-transfer, and bridge routes have parallel Lean/vector/Rust raw SCALE conformance slices for `MintCoinbaseArgs` / `CoinbaseActionPayloadScaleWire`, bounded `ShieldedTransferInlineArgs` / `ShieldedTransferInlineScaleWire`, bounded `ShieldedTransferSidecarArgs` / `ShieldedTransferSidecarScaleWire`, `OutboundBridgeArgsV1` / `OutboundBridgeActionPayloadScaleWire`, `InboundBridgeArgsV1` / `InboundBridgeActionPayloadScaleWire`, and `BridgeVerifierRegistrationV1` / `BridgeVerifierRegistrationScaleWire`; the inline-transfer and sidecar-transfer slices both include bounded empty, one-output, and stablecoin-some product lanes with proof, commitment, ciphertext or ciphertext-hash/size, balance, binding, and stablecoin payload vectors. The bounded codec gate now carries concrete PendingAction, MintCoinbaseArgs, ShieldedTransferInlineArgs, ShieldedTransferSidecarArgs, OutboundBridgeArgsV1, InboundBridgeArgsV1, and BridgeVerifierRegistrationV1 SCALE wire witnesses, exact-decode adapter equality, metadata ordering, and canonical publication facts on one review surface. This narrows the parser-internal equivalence gap for native metadata and the live pending-action/action-request path; arbitrary custom candidate-artifact payload grammars, arbitrary stablecoin policy semantics beyond the covered route wire fixtures, parser implementation correctness for all arbitrary bytes, and full native-node equivalence remain explicit residuals.

The pre-heavy resource-bound surface composes native resource-budget, RPC admission, sidecar upload, mineable-action admission, action-request projection, transfer payload admission, candidate-artifact admission, bridge resource admission, tx-leaf parser/resource bounds, receipt-root schedule/resource bounds, and sync response-count/range/resource admission into one Lean certificate. This keeps the heavy proof, receipt-root, sync import, and block-template paths behind bounded cheap predicates without adding runtime work beyond the existing admission helpers. The inbound sync response import path has its own Lean/vector boundary for count-before-sort/import admission, sorted-height projection, bounded import progress, stop-on-first-error and stop-on-missing-parent behavior, distinct stored-noncanonical accounting, and progress-aware continuation decisions. A fully consumed response with no canonical import, including an all-known or newly stored side-branch response, cannot authorize an immediate unchanged request: when the local tip is no higher than the peer target, including equal-height fork discovery, follow-up requires a different well-formed recovery range or an explicit deferred backoff. Production binds this boundary through `admit_and_sort_native_sync_response_blocks`, `NativeSyncResponseImportProgress`, and the useful-recovery range filter. The materialized end-to-end review now also consumes the raw-ingress commitment/nullifier integrity certificate, so accepted materialized transfer publication carries replayed supply, commitment-root and leaf-cursor publication, exact canonical commitment/nullifier/bridge replay rows, append mutation counts, privacy, and admission safety on one proof surface. The materialized DA-blob refinement separately proves and gates that inbound bridge replay rows remain in replay projection while only materialized transfer ciphertexts feed consensus DA blob bytes and roots, including the mixed ordering where the inbound bridge replay row precedes the sidecar transfer row.

Native fork recovery treats an announced block whose parent is absent as `MissingParent`, not `AlreadyKnown` and not canonical progress. Every nonempty response must be a contiguous prefix of the exact peer-bound outstanding request before import; suffix-only, gap, duplicate-height, wrong-parent, and unsolicited responses reject without reconstructing a chain. Every supplied record is then classified against its exact persisted bytes as known-exact, missing, or terminally mismatched. This permits a connected `known / missing / known` response to replay the complete supplied path and persist only the missing connector, while a same-hash metadata mismatch performs no write. Outbound request state distinguishes response-authorizing `InFlight` entries from non-authorizing cooldown fingerprints, so a late duplicate cannot consume the cooldown and re-enter import. A missing-parent recovery first widens and then pages adjacent protocol-capped windows backward, so ancestry search is not limited to one 256-block message. The peer-bound recovery cursor survives ordinary request expiry. While an exact anchored target has a fresh current-peer request or owns an in-flight import, a higher unverified hint from any peer, including the same peer, cannot replace it. Finish the admitted exact target before following a moving unauthenticated horizon; a newer hash supplies no ancestry proof for the current cursor. Once the request expires or the exact target resolves, the existing target-admission rules apply. Verified target evidence and fork choice are unchanged; The live compact-tip handler additionally defers compact hints while any import queue entry remains active and retains the current anchored target peer's pending body/import ownership through completion consumption. The queue remains authoritative after a worker clears the node import flag or resolves and clears its exact target, until the loop consumes its result. This includes a higher hint from another peer; once the queue releases the owner, ordinary hint admission resumes. This changes hint scheduling only; worker teardown, queue reservations and durable evidence checks are unchanged. forward pages bind their first parent to the preceding verified response tip, and a page containing the advertised target height must carry the advertised target hash. Equal-height ancestor pages, including the first bounded request before a recovery cursor exists, do not resolve the target or enter ordinary stale-tip suppression. Both immediate announcement scheduling and deferred periodic scheduling retain this recovery context, so a verified all-known prefix can advance to the next exact parent-bound page. Once a response connects to known storage, a response that stores only noncanonical blocks is tracked separately from canonical advancement and the next request walks forward from that verified side-branch tip. A connected nonwinning suffix is fully replayed on carried candidate state before persistence, then its missing block records are admitted by one count-parameterized `NoncanonicalBlockRecord` manifest, installed with one sled `Batch`, and followed by the explicit durability barrier before the import reports success. A contiguous canonical tip-extension chunk likewise replays each block on carried candidate state before one `TipExtensionBatchCommit` manifest-gated sled transaction; the durability barrier completes before the new canonical state is published. Empty, malformed, stale, busy-import, worker-failure, and import-error paths retain the exact completed request as a cooldown fingerprint; the node neither redownloads a truncated prefix nor indefinitely requests the same child-only range. The mining sync gate stays closed while the hash-anchored target remains unresolved. A compact `AnnounceTip` and a full `Announce` that stops at `MissingParent` remain peer-bound unverified hints: neither may open the gate. Supplied height, hash, or cumulative work is never sufficient to resolve a target. A nonwinning target clears only from its exact previously validated durable local row, with matching hash and height and a fresh local fork-choice comparison against the canonical tip. Compact announcements check that independent local evidence before scheduling redundant downloads; an unknown announcement still supplies no validity authority. For newly fetched evidence, the authorized response must be fully processed before the exact durable row may resolve the target. Resolution clears only the still-matching target and preserves unrelated or newer targets. The exact unverified-target eviction helper retains a closed gate, clears only the still-matching request/cursor tuple, and places the peer in a bounded 20-second cooldown. Terminal invalid or empty responses, failed chunk sessions and unanswered ordinary range requests use exact eviction. A recovery page retains its cursor across ordinary expiry. At an exact eviction boundary, an immediate reannouncement from that peer is ignored while a lower honest target may become eligible. This is bounded per-peer anti-pinning behavior, not Sybil resistance, quorum evidence, or proof that another advertised target is valid. These production bindings do not prove sled batch/transaction atomicity, operating-system fsync semantics, hash-key uniqueness, arbitrary raw replay correctness, or convergence for every deep fork.

On a seeded restart, a large canonical block may be announced only by height and hash. An equal compact tip still needs no range request. It can prompt a local check of the head already verified by startup replay. The node requires an exact durable best pointer, canonical height index and complete stored record for that non-genesis head. Only the idle, unobserved initial target can record the verified local height. The ordinary mining gate then rechecks its coherent target snapshot. No peer claim supplies validity, clears recovery work or supersedes another target.

Before admitting a compact peer tip as unverified, native sync reloads its exact durable local row and compares its height and fork-choice metadata with the current canonical tip. A previously validated non-winning tip is handled without publishing temporary mining unavailability. The preflight may resolve the still-selected exact losing tuple or a verified unanchored startup/resolved target at or below the local best; it preserves every unrelated anchored, unknown, or higher target and its recovery state. Missing rows, stored winners, height mismatches, and lookup failures follow ordinary unverified admission. Gate publication still uses a coherent target snapshot, so a concurrent unknown target remains closed. This scheduling change preserves the existing block validation, fork choice, work bytes, target, cached-job expiry, and stale-parent rules.

Peer transport drives reads and writes concurrently after the existing encrypted handshake. Exactly one reader and writer share the original directional channel; synchronous encryption and decryption finish before socket waits. A canceled or failed frame poisons the session, and the driver drops both halves instead of reusing a consumed nonce or partial frame. A write or command-queue wait expires after 30 seconds; absence of a valid inbound frame expires the session after 90 seconds. A rejected duplicate never refreshes the admitted session's heartbeat, and an old disconnect cannot remove a replacement session.

Directed protocol delivery retains at most 64 messages globally and eight per peer, including the active queue-admission future, with one active send per peer to preserve FIFO order. Both protocol and peer byte reservations remain owned until admission or rejection. Per-peer overflow is an explicit local rejection that releases reservations; the shared dispatcher continues handling independent peers. At the global cap it stops consuming component outbound messages until capacity returns while continuing commands, completions and heartbeat work. Full inbound protocol-handler queues also reject promptly. Queue admission is not a wire acknowledgment; native sync and pending-action rebroadcast retain responsibility for their existing retries. These scheduling bounds change no message bytes, cryptographic parameters, consensus rules or proof acceptance, and do not prove network convergence.

Native sync preserves the legacy postcard enum bytes for ordinals 0 through 3. The active exact locator and action-body carrier occupies ordinals 4 through 7: `AnnounceLocator`, `ResponseLocators`, `BlockBodyRequest`, and `BlockBodyChunk`. The incompatible stored-metadata-record fallback variants `RequestBlockChunk` and `BlockChunk` occupy ordinals 8 and 9 but reject in the raw tag prefilter before postcard can allocate any length-bearing field. Ordinal 10 `AnnounceTip` is active only as a bounded, unverified height/hash hint: it may close the mining gate and schedule an ordinary request, but it cannot import a block, prove a tip, open or resolve the gate, or count as canonical progress. This is an append-only extension, not capability negotiation; large-block interoperability requires both peers to support the exact locator/action-body carrier.

Large blocks are announced or returned as exact locators and their canonical action bodies are requested one at a time by block hash. The locator binds the active schema, chain, rules, height, block and parent identities, cumulative work, exact body length, body hash, and derived bounded chunk count. Every non-final `BlockBodyChunk` fills the fixed chunk cap and the final chunk equals the exact remainder; peer/global reassembly counts, bytes, idle lifetime, and absolute lifetime are capped before retention. Completion requires the exact accumulated length and body hash, bounded full-consumption decode, canonical re-encoding, and equality with the locator before the block reaches the existing authorized import path. The retired metadata-record chunk model remains useful conditional analysis, but ordinals 8 and 9 are deliberately unreachable and provide no production validity or availability path.

An unsolicited inline block announcement is capped at 256 KiB. A requested historical response takes the longest contiguous prefix that fits both the 8 MiB sum of canonical body sizes and the 8 MiB encrypted-frame budget, even when individual blocks exceed 256 KiB. When the first body alone exceeds either budget the sender returns exactly one locator. A later oversized body waits for the next request. This uses the existing wire messages, body verification, request authorization and sender rate limits.

After full startup replay, the node seeds its in-memory ASERT difficulty cache from the validated canonical snapshot. It binds the most recent 256 eligible parents to the exact activation anchor and its parent. This covers the retained tip and the predecessor needed for direct announcements. A separate cache retains up to 4,096 completed entries at heights divisible by 128. A historical request within this coverage can follow at most 127 parent links to a cached hash or the activation anchor. Completed lookups maintain both caches as the chain grows. Stored-branch adoption compares the selected projections with the entire streaming replay input. After successful durable commit, readback and publication checks, the node replaces both caches and clears partial walks. A walk already in flight cannot write into the replacement cache. Each hit requires the exact parent projection and rereads both anchor rows. For stored rows visited during ASERT resolution the node recomputes the header hash and checks the seal. Canonical difficulty checks also verify the parent and anchor height indexes. An uncached branch walks its own ancestry in bounded steps. Restart discards the old caches and any partial walks.

Historical action chunks sample storage health and canonical membership before validation and again after constructing the response. A separate publication lock protects each sample. Fork writers keep the existing block-store mutex through validation and replay but take the publication lock only for the write and durability barrier. Canonical writers hold it through commit, durability, readback and in-memory publication. If durability, post-commit readback or generation checks fail, they mark storage unhealthy before releasing the publication lock or either writer mutex. Each chunk sample waits up to one second for the lock. A timeout yields an error without data. The lock budget and ancestry budget leave disk I/O, scheduling and the cost of body validation outside their bounds.

Periodic retries and repeated hints check for an unanswered ordinary range request before renewing a peer's unverified target. Only the exact peer, height and hash with an outstanding in-flight request older than its lease can expire this way. Pending body transfers, imports, recovery pages and locally deferred requests retain their existing ownership. Expiry keeps mining closed while the node awaits fresh sync evidence. The highest recently announced height is diagnostic only.

A valid authorized locator response that arrives while the local peer body queue is busy, or while bounded queue capacity is exhausted, is deferred through the existing retry path. Locator identity, shape, order, count and advertised-tip validation still runs first. Local backpressure does not classify an honest peer as malformed or evict its unresolved target; malformed responses retain their terminal rejection behavior.

Validated sync response prefixes retain their forward recovery cursor across a peer handoff only when the exact target height and hash remain identical. The completed body stays bound to its original authorized request, hash, parent and proof checks. Durably verified recovery rows may advance traversal without claiming canonical progress; ordinary stale skips may not. Late prefixes cannot rewind a later cursor, and a complete target response clears obsolete traversal.


These caps bound session cardinality, canonical segment count and size, and each admitted raw record; they are not a process-RSS or completion-peak bound. At completion the receiver can transiently own segmented chunks, a consolidated raw record, the decoded metadata, exact-decoder work, and the current encrypted/decrypted protocol frame, with sled pages and allocator residency outside that accounting. The sender can retain one raw sled record per active serving session. After the common import handoff, winning-fork adoption exact-classifies and durability-flushes missing rows, then uses compact ancestry and one-stored-body-at-a-time replay/index passes instead of retaining a full-body branch vector. Replay state and canonical output-plan/write-set data still scale with history, state, or canonical outputs. Regression coverage therefore includes append-only legacy bytes, a valid record requiring more than four authenticated chunks, invalid request/chunk floods that consume zero workers, idle and hard expiry, failover and explicit close release, strict canonical length/order/offset admission, malformed schema and digest rejection, total/chunk oversize rejection, and the common successful import path; those tests establish the named structural bounds, not a global heap bound.

The formal response-import trace is admitted only when it covers every response block or ends at an explicit error/missing-parent stop. An incomplete nonterminal outcome trace cannot certify continuation or recovery behavior.

Native announced-block pre-PoW admission is represented separately in Lean: generated vectors check checked next-height arithmetic, parent-hash agreement, strict timestamp advancement, future-skew bounds, and hash/work-hash equality against the production native import helper before PoW metadata verification and body replay. This proof does not prove PoW hash-threshold validity, wall-clock correctness, fork-choice liveness, action validity, or complete native-node equivalence.

Native local mined-work admission is represented separately in Lean: generated vectors check current-best parent-hash agreement and checked next-height arithmetic against the production mined-block import helper before pending-action replay, body commitment checks, supply accounting, and PoW metadata verification. `Hegemon.Native.MinedBlockCommitPublication` now composes local mined-work freshness, native block-commitment admission, and atomic mined-block commit-manifest admission into one accepted publication surface before production order gates publish mined state or broadcast, and its generated publication vectors bind the production helper rejection order as mined-work, block commitment, mined-manifest kind, then manifest shape. `Hegemon.Native.BlockActionReplayPublication` similarly binds decoded action publication at zero runtime cost: generated vectors check that the production helper composition rejects in the modeled order of block-action validation, block replay, wire replay projection, action-row agreement, and bridge replay-row agreement before a decoded action block can be treated as replay-safe. Native mined-block import also verifies final PoW metadata before the atomic mined-block sled commit, in-memory state publication, or broadcast, and the blueprint gate plus regression coverage keep invalid local seals from partially mutating pending, commitment, or supply state. Native work templates carry the exact prepared action snapshot used to derive their pre-hash, including auto coinbase actions, so mined-block import does not depend on the bounded prepared-work cache surviving until a seal is found. The importer constructs the next in-memory state on a clone, commits the block record, height index, best pointer, canonical state/replay/ciphertext indexes, and pending-action removals in one sled transaction, flushes the durability barrier, reads back the persisted best pointer, height index, and block record, and only then publishes that state to the running node. After local mined or announced tip-extension commits, the remaining mempool is revalidated against the advanced canonical state and any now-invalid pending actions, such as siblings that spend a just-mined nullifier, retired candidate artifacts, or persisted coinbase actions on auto-coinbase nodes, are durably removed before publication. Winning canonical reorg import first exact-checks and durability-flushes every required block record, then uses `CanonicalSuffixReorgCommit` with zero block-record writes to update the height indexes, canonical commitment/nullifier/bridge replay/ciphertext indexes, ciphertext archive, pending-action tree, and best pointer before persisted-head readback and publication. Startup canonical-index repair now rebuilds the canonical commitment/nullifier/bridge replay/ciphertext index/archive set through one sled transaction after planning. Nonwinning announced side-branch records are persisted through a named helper and regression-checked across reopen without canonical height-index replacement; the formal-core regression set also covers a restarted side branch whose sidecar transfer/nullifier rows and disabled inbound bridge replay key fail closed before any canonical publication rows change. The explicit native storage-durability admission kernel and generated Rust vectors now gate mined-block commit, canonical reorg, canonical-index repair, nonwinning side-branch persistence, pending-action staging, sidecar staging, startup staged-sidecar repair, startup pending-action quarantine cleanup, and genesis bootstrap/repair through a typed operation-supported database durability barrier before publication, success, or open completion; unsupported storage-operation labels reject before transaction or flush status can be accepted. This proof does not prove PoW hash-threshold validity beyond the production verifier call, action validity, arbitrary raw parser internals, proof-system soundness, sled transaction implementation correctness, operating-system fsync semantics, disk firmware behavior, fork-choice liveness, positive inbound bridge mint publication while that release path is disabled, or complete native-node equivalence.

Native mining work-template admission is represented separately in Lean: generated vectors check checked next-height arithmetic and checked Work48 cumulative-work advancement against the production helper called before `prepare_work` constructs a header preimage, and blueprint bindings require auto-coinbase assembly before root preview, supply advancement, bridge-message extraction, or header hashing. This proof does not prove pending-action preview correctness, action validity, header hash security, PoW seal search/liveness, storage durability, fork-choice liveness, or complete native-node equivalence.

Native-node memory claims use three distinct evidence classes. Process RSS, private-anonymous residency, high-water marks, and OOM events are operating-system measurements. Repeated full-chain metadata/body decoding in the former mining hot path and simultaneous owned values visible in source are confirmed allocation behavior. Allocator arena or high-water retention after those values are dropped is an inference unless a heap profiler identifies retained live objects. Canonical work preparation, mining status, mined-work revalidation, and compact header-history projection perform no active full-chain reconstruction. Scalar and header-only RPCs read compact tip fields instead of cloning the tip's action body; body-returning RPCs and bounded timestamp/archive queries still decode the specific records they return. Structural regressions can prove that a particular work/status/import path performs no full-chain reconstruction and stays within a metadata-read ceiling; a controlled RSS soak can demonstrate bounded observed behavior, but neither result alone proves the absence of every logical leak or allocator-retention effect elsewhere in the node.

Native recursive-artifact context admission is represented separately in Lean: generated vectors check checked next-height arithmetic before native recursive artifact verification builds the consensus block header context passed to the backend verifier. This proof does not prove tx-leaf proof soundness, recursive proof cryptographic soundness, DA-root binding, statement-commitment hash security, storage durability, fork-choice liveness, or complete native-node equivalence.

Reusable consensus and light-client PoW admission also fail closed on u64 height overflow and fixed-width cumulative-work overflow. The Lean PoW kernel models checked next-height arithmetic alongside compact-target, timestamp, hash-threshold, Work48 cumulative-work behavior, the consensus retarget target-adjustment clamp, compact retarget re-encoding, and retarget-boundary scheduling/history requirements; generated vectors check the generic consensus admission and retarget helpers, and focused regressions cover both `PowConsensus` admission and bridge/native `verify_pow_header` so a parent at `u64::MAX` cannot admit a same-height child through saturating arithmetic. `PowConsensus` now rejects cumulative work that exceeds the 48-byte work domain instead of retaining an unbounded `BigUint` value.

### 0.4 zk bridge posture

Hegemon is still a pure PoW chain. Canonicality is valid-header execution plus greatest fixed-width cumulative work; zkVM receipts, bridge relayers, verifier registrations, and external-chain proofs are not fork-choice inputs. The Lean fork-choice kernel proves the two-tip work/height/hash tie-break, selected-tip source, and no-lower-work facts, and generated vectors bind both the shared consensus helper and native import wrapper to that executable spec. The formal blueprint now enforces theorem-indexed production order/dominance constraints across every current order gate, including native announced-block fork-choice publication. Because the Rust binding checker is a conservative textual gate rather than a control-flow proof, ordinary closure-contained and unpolled-async guard calls cannot satisfy bindings, result obligations, or dominance constraints; the only closure exception is the exact consumed `filter(...is_ok())` obligation. Production `Iterator::any` and `Vec::retain` binding sites use explicit loops so same-named custom methods cannot claim eager closure execution. Macro token trees, raw literals, statically dead short-circuit operands, Unicode identifier suffixes, and caller-parameter shadowing cannot spoof a bound call, while any short-circuit RHS guard is excluded from dominance evidence. Source-bound target-review digests likewise read only bounded, repository-contained, non-symlink regular files. This still does not prove network convergence, liveness, or adversarial mining schedules. The bridge model is a zk light client over Hegemon, not a new finality layer.

The atomic Poseidon2 V8 application gate uses one additional, deliberately narrow closure obligation. The dedicated source checker selects the unique `hegemon-node` package library and operator-binary sources through locked, offline Cargo metadata, follows the ordinary attribute-free library-to-`native`-to-`node_impl` module chain, requires one public nongeneric `NativeNode` with the exact eleven private `sled::Tree` fields, and pins the exact synchronous mined-commit and canonical-suffix-reorg method signatures plus their local planners. In both methods, the application helper must be the unique first direct `...?;` statement inside `self::__hegemon_pinned_sled::transaction::Transactional::transaction` over the ordered eleven-tree tuple, and the outer transaction result must itself propagate. The helper must call the rooted typed-plan raw apply before producing actual count one, emit zero only for no plan, compare that observed count through the rooted `super::block_flow` evaluator, and return the actual count. The selected evaluator, its fourteen count helpers, and raw typed apply are macro- and compiler-selection-free, use rooted `Result` variants, and are pinned by one ordered parsed-AST digest; `cfg!`, environment/profile gates, unconditional success, helper substitution, bare-result shadowing, and enclosing-impl selection mutations reject. The sled alias is one unconditional top-level external-crate declaration in the exact implementation file, so a crate-root self-alias or a dead/sibling fake module cannot redirect the transaction surface; recursive outer-scope `return` and macro exits before the transaction reject. Wrapper receivers, incomplete tuples, reordered closure bindings, wrong helper tree/plan/manifest/context arguments, conditional or delayed helper calls, prior writes, duplicate calls, nested closures, ignored results, and recovery combinators reject. This is a count-only source obligation: its token-AST ratchet is not a compiler/name-resolution or deployed-binary identity proof, and it does not prove sled's transaction implementation, operator/service reachability, the typed plan's exact rows, or the absence of arbitrary indirect post-helper row mutation. The immutable typed plan, raw apply, exact readback, rollback, cardinality, and reopen tests remain the row and semantic authority.

The long-range proof wire decoder is checked against an independent raw-byte oracle for exact consumption, compact-length canonicality, allocation caps, output-tail guest reconstruction, and mutated valid wires.

The v0.10.0 native header surface now exposes bridge-friendly commitments: `chain_id`, `rules_hash`, `cumulative_work`, `kernel_root`, `message_root`, `message_count`, and `header_mmr_root`/`header_mmr_len`. The header MMR is a real Merkle Mountain Range over historical header hashes, and outbound bridge witnesses use compact MMR openings plus deterministic FlyClient-style samples instead of replaying every header from genesis. The shared `consensus-light-client` crate owns the deterministic `PowHeaderV1` verifier and is intentionally `no_std + alloc` compatible so the same logic can be used by the node, witness builders, and zkVM guests. Single-header direct receipts are fixed one-confirmation receipts: the verifier reconstructs their output with `confirmations_checked = 1` and the caller-supplied `min_work`, so claimed output fields cannot self-assert extra maturity. The long-range bridge verifier routes its cheap structural admission table through a Lean-conformance-checked helper for verifier hash, message count, checked trusted-checkpoint sample-start arithmetic, height/MMR length, message source, minimum `8`-sample FlyClient policy, FlyClient sample shape, confirmation, tip-work, and output-binding checks; header-MMR parent/root transcript bytes, direct-receipt one-confirmation admission, and deterministic FlyClient sample transcript/index derivation are also Lean-conformance-checked against the production helpers. The long-range proof wire decoder rejects trailing/truncated input, non-canonical SCALE compact lengths, under-minimum or over-cap sample counts, over-cap message/payload/MMR/sample vectors before allocation, and guest output-tail tampering by reconstructing the expected checkpoint output from decoded fields. Native outbound bridge witness export admission is Lean-conformance-checked too: malformed explicit block hashes fail closed instead of falling back to a latest-message scan, the no-explicit-hash latest-message backscan is bounded and Lean-conformance-checked to select the newest eligible canonical bridge block while failing closed on canonical action-decode corruption, exported blocks must be known and canonical at their height, action decoding and message-index selection must succeed, parent headers must exist, the reported confirmation count is computed with an explicit tip-before-message rejection plus u32 capping, and safe RPC rejects exports whose current implementation would materialize more than the bounded header-history window. Lifting that last cap requires a persisted indexed header-MMR opening store, not a larger unauthenticated RPC allocation. SHA-256, BLAKE3 transcript-hash security/equivalence, MMR hash binding, full long-range wire-grammar formalization, and probabilistic FlyClient sampling soundness remain separate assumptions. The native node still performs full validation of shielded state, nullifiers, recursive block artifacts, DA roots, supply accounting, and future-skew bounds outside that minimal light-client kernel.

Bridge messages are protocol actions, not log scraping. `protocol-kernel` defines the bridge family and `BridgeMessageV1`; outbound bridge actions are ordered into a canonical `message_root`, while inbound bridge actions consume proven messages once with replay protection keyed by `(source_chain_id, source_message_nonce)`. Native decoded bridge action payload admission is Lean-conformance-checked for bridge-family routing, clean state-delta scope, supported action IDs, outbound payload presence, inbound proof-receipt presence, replay-key/message binding, Hegemon destination binding, and payload-hash binding before replay-set import or receipt verification. The outbound, inbound, and verifier-registration bridge route payloads now also have raw SCALE wire conformance slices for `OutboundBridgeArgsV1`, `InboundBridgeArgsV1`, and `BridgeVerifierRegistrationV1`, including exact length, compact-prefix canonicality where dynamic vectors exist, full consumption, and canonical re-encoding against production decode. The native bridge resource gate is Lean-conformance-checked too: encoded bridge `public_args` stay under the native action cap, inbound proof receipts stay under the 512 KiB receipt item cap, bridge message/outbound payload bytes stay under the 65536-byte light-client payload cap, and oversized inbound receipt or message payloads reject before payload-hash binding, nested receipt decode, or receipt verification. The bridge mint-safety Lean slice also proves that a freshly imported inbound replay key remains present through accepted raw-projected replay tails, preserving the replay-state accounting boundary that prevents a modeled replay key from being consumed and then lost before final state publication; the startup bridge-replay reload slice now exposes loaded consumed replay handoff facts, and the raw-ingress bridge publication layer consumes them while naming the final canonical replay publication facts directly, including final membership and duplicate-rejection handoff. The decoded bridge mint payload gate is now represented separately in Lean and Rust conformance vectors: verified receipt handoff exact-decodes `BridgeMintPayloadV1`, checks the payload hash and receipt message hash, requires the v1 payload version, Hegemon destination, nonzero recipient commitment, nonzero bounded amount, and non-native asset id, then still enters the disabled mint/replay policy. The abstract bridge mint/replay policy is represented as a separate Lean decision table and production Rust helper: unverified or mismatched receipts reject before replay import, consumed replay keys reject before mint authorization, unauthorized or mismatched amounts reject after fresh replay, and accepted inputs expose the imported replay key plus immediate duplicate rejection. The Lean replay model uses set-style pending-key removal to match production `InboundReplayState`, and formal-core now checks schema-v2 Lean-generated vectors for that abstract table against the Rust helper, including exact next consumed/pending replay sets. The live native receipt handoff now threads the current replay state into that policy after decoded receipt-output admission and keeps `mint_authorized = false`, so even a verified experimental receipt fails closed until a PQ-clean mint decoder and authorization path are production-bound. This is a reusable theorem target for the future PQ-clean bridge mint decoder; it does not enable minting or prove external receipt soundness. Decoded inbound receipt-output admission is Lean-conformance-checked as a separate post-verifier table for source-chain, rules-hash, nonce, message-hash, tip/checkpoint confirmation arithmetic, native confirmation-width overflow, confirmation overstatement, minimum confirmations, and rejection precedence; production rejects unrepresentable confirmation counts instead of saturating them. The release native node no longer links `risc0-zkvm` because that crate resolves Groth16/BN254 verification code through its standard verifier surface. Hegemon-to-Hegemon RISC Zero receipts therefore remain an offline/experimental transport envelope only: the node parses enough of the envelope to validate message binding preconditions and the post-verifier output admission table is ready for any future decoded output, then rejects inbound staging until a PQ-clean verifier integration is available. The fail-closed release-verifier decision table itself is Lean-conformance-checked so image-id mismatch, journal decode failure, and verifier-disabled rejection precedence cannot drift silently. The PQ bridge path must verify native STARK/hash-based receipts rather than Groth16/KZG wrappers.

The bridge statement is intentionally proof-system agile. `zk/cashvm-bridge` is the first non-RISC-Zero adapter experiment: it maps the same Hegemon `BridgeCheckpointOutputV1` plus `BridgeMessageV1` into SHA-256-friendly CashVM objects, models a 128-byte CashToken state commitment, and measures BCH-style standardness constraints. The CashVM bridge output derives its token category from the committed bridge instance id, mint payload destination chain, and asset id, and derives its recipient locking-bytecode hash from the payload destination chain and recipient commitment; the spend model recomputes those bindings before accepting a state transition. The output also carries the trusted-checkpoint digest, and CashVM spends require it to match the previously accepted checkpoint digest before any replay or supply state can advance. The state commitment stores a bridge-policy hash over verifier script hash, expected destination chain, bridge instance id, PQ soundness floor, and flags, so payloads for another destination or bridge instance cannot reuse the same singleton state. The default Rust spend model is fail-closed without an explicit `CashVmProofVerifier`, and the verifier hook must accept the proof envelope after statement digest, verifier-script hash, and PQ soundness policy checks before replay or supply state can advance. CashVM replay state is a sparse replay-set root over `(source_chain_id, message_nonce)`: spends prove the previous root with an empty leaf and the next root with a consumed leaf under the same sibling path, so successor-state duplicate replay fails while out-of-order BCH exits remain spendable. That replay-set update is Lean/vector-checked alongside the CashVM mint-binding and proof-admission tables. Current measurements show the 9951-byte compact Hegemon long-range proof input and 548-byte CashVM bridge output fit one standard CashVM transaction model, but the measured RISC Zero STARK receipt envelopes do not: the 224508-byte succinct envelope needs about 23 stack-sized pushes or 3 proof-fragment transactions at a 90000-byte fragment payload, while the 492158-byte composite envelope needs about 50 stack-sized pushes or 6 fragment transactions. That is why a production BCH landing area should target a CashVM-native STARK/hash verifier object, not a raw RISC Zero receipt blob or any verifier stack that drags classical SNARK/curve code into the release node.

The bridge mint payload handoff now has a raw-byte refinement layer as well as a decoded policy table. `Hegemon.Native.BridgeMintPayloadRawAdmission` requires raw `BridgeMintPayloadV1` SCALE bytes to exact-decode, consume all bytes, and canonically re-encode before `Hegemon.Bridge.MintPayloadAdmission` policy facts are exposed; the Rust gate derives payload-hash, receipt-message, version, Hegemon-destination, recipient, amount, and asset predicates from real inbound bridge bytes while positive minting remains disabled.

### 0.1 Explicit overheads relative to classical private-money stacks

Contributors routinely ask how these PQ and MASP design choices differ from classical ECC-based shielded pools. The high-level
costs are:

* **Cryptographic payload sizes** – ML-DSA/ML-KEM artifacts are orders of magnitude larger than the ECC keys, signatures, and
  ECIES-style ciphertexts used by classical private-money systems. Even though the spend circuit keeps the “prove key knowledge inside the ZK proof”
  model (so there are no per-input signatures), block headers, miner identities, and the note encryption layer all absorb PQ
  size bloat: ML-DSA-65 pk = 1,952 B vs ~32 B Ed25519, signatures = 3,309 B vs ~64 B, ML-KEM ciphertexts (note encryption)
  = 1,568 B vs ~80–100 B for Jubjub-based ECIES. Runtime AccountIds hash PQ public keys with BLAKE2 into SS58-compatible 32-byte
  identifiers so extrinsic signing and PoW seal verification share the same PQ scheme without changing address encoding.
  Network/consensus plumbing must therefore expect materially larger payloads.
* **Proof sizes and verification latency** – Trading Groth16/Halo2 for a transparent STARK stack removes the trusted setup but
  makes proofs much chunkier: tens of kilobytes with verifier runtimes in the tens of milliseconds, versus sub-kilobyte Groth16
  proofs with millisecond verification. The spend circuit, memo ciphertexts, and block propagation logic all need to budget for
  that bandwidth/latency overhead.
* **Circuit-level MASP costs** – Supporting multi-asset notes requires in-circuit sorting/aggregation of `(asset_id, delta)`
  tuples, introducing an \(O((M+N) \log (M+N))\) constraint factor that single-asset equations avoid. We explicitly accept
  this blow-up because it stays manageable at the target `M, N` and keeps the user model aligned with MASP-style semantics.

These considerations don’t change the core protocol, but they should show up in performance estimations, benchmarking, and any
communication that compares this system to the status quo.

---

Release JSON cannot authorize the V8 route by declaring that a check passed. Every locally executable certificate, report, receipt, and release manifest must have an exact source-owned command inventory. The successor checker executes each command without a shell and parses canonical JSON that binds a clean Git revision, the recomputed source inventory before and after execution, both retained proof hashes, the deployed security report, the reviewed release workflow, and the complete native capability identity. Release source inventory v2 covers the shipped package graphs rooted at `transaction-circuit`, `hegemon-node`, `wallet`, and `walletd` under their exact release feature selections, loads active workspace-excluded path packages such as the vendored Reed-Solomon package recursively, records inactive optional path dependencies such as the standalone SHAKE replacement as excluded, and includes the root Cargo/toolchain files plus the complete `formal/crypto` and `formal/lean` source trees while excluding their build outputs. Built verifier paths are not trusted after hashing: Linux release verification copies the exact opened bytes into an anonymous memfd, applies the write, grow, shrink, and seal seals, reads the sealed bytes back, and executes only through the inherited `/proc/self/fd` descriptor. Hosts without that Linux facility reject authorization before starting the verifier. The capability identity covers network, circuit and crypto version, route tuple, relation digest, activation height, stablecoin genesis root, and the distinct note genesis root; root-only fresh activation permits only the canonical empty depth-32 note root. A separate executable receipt must prove that the relation, wallet projection, and native projection all reject nonzero `value_balance` while the transparent pool is disabled. Adaptive whole-view and global-lifetime security receipts must name fixed formal sources and future-only positive deployed theorems, bind those source digests, the full source inventory, capability, both proofs, and a concrete floor of at least 128 bits; the existing conditional component theorems cannot satisfy them. Independent review has a strict ML-DSA-87 detached-signature format that reads and hashes the exact 2,592-byte public key, canonical review artifact, and 4,627-byte signature from source-trusted paths. No review trust root or positive theorem command is registered in this revision.

Lifecycle JSON also cannot authorize by naming stages. The successor gate executes the exact source-owned lifecycle commands, hashes and parses their observed outputs, compares them with the positive check and stage receipts, and requires every stage to name the retained primary proof SHA-512, its exact byte length, and the same complete capability identity. The command receipt independently binds a positive parent height, the activation-height child, the exact relation digest, the capability note-genesis anchor and transitioned note root, and stablecoin current/before/after roots equal to the capability genesis root. It must state that the production verifier ran and that parser labels, caches, receipts, and sidecars supplied no validity authority. All executable-evidence and lifecycle command inventories, the review trust-root inventory, and the source authorization registry are empty in this revision, so these stronger evidence paths remain deliberately uninhabited and production stays disabled.

Release-verifier execution is intentionally Linux-only. The sealed memfd has no mutable directory entry, its exact bytes and seals are checked before and after execution, and the original source descriptor is also rechecked. Darwin and every other non-Linux host fail before spawning an external verifier; no Darwin release-authorization support is claimed.

The sealed verifier does not make an untrusted build trustworthy. Before authorization may invoke `git`, `cargo`, or any evidence or lifecycle executable, a separate source-owned hermetic-root record must bind one root-owned read-only Linux mount, the checkout and Git metadata, dependency cache, release manifest, Python bootstrap and runtime libraries, toolchain commands, exact owner/mode/byte/hash identities, and an empty-`PATH` fixed environment. That source-owned inventory is empty, and the trusted mount validator and descriptor-bound command dispatcher are explicitly unprovisioned, so production stops before any PATH lookup or subprocess. Developer fixtures can inject process runners only as nonauthorizing parser tests. Permanent fake-PATH `git` and `cargo` regressions require that neither binary executes at this boundary.

## 1. Cryptographic stack (primitives only)

### 1.1 Signatures

Use *only* NIST PQC signatures:

* Primary: **ML-DSA** (Dilithium, FIPS 204) for “everyday” signatures. ([NIST][1])
* Backup: **SLH-DSA** (SPHINCS+, FIPS 205) for long-lived roots of trust (genesis multisig, release-signing keys, etc.). ([Cloud Security Alliance][3])

Where they're used:

* **Consensus / networking**:

  * Identity-bearing consensus profiles and authenticated network envelopes use ML-DSA where their explicit protocol rules require signatures.
  * Active native V2 block metadata is identity-free: miners do not attach a public key, identity commitment, or signature, and shielded coinbase actions express reward ownership.
  * PQ network identity seeds are generated from OS entropy, persisted under the node base path (for example `pq-identity.seed`) or provided via environment override, and never derived from public peer IDs.
  * PQ session establishment uses fresh OS-random KEM encapsulation seeds and transcript nonces for every handshake so reconnects between the same long-term identities cannot reuse AEAD key/nonce pairs. PQ Noise session HKDF labels/input ordering, role-to-key mapping, 96-bit nonce layout, counter overflow behavior, InitHello/RespHello/Finish signing preimage grammar, PQ-native handshake-to-channel composition, transport-completion facts, wrapper-completion facts, KEM OS-RNG seed-source facts, first and arbitrary bounded peer-frame slot/nonce admission, failed duplicate/future open preservation, same-role role-misbind rejection, and legacy secure-channel comparison are checked against executable Lean models. The production channel-safety certificate now explicitly proves OS-RNG ML-KEM seeds are not public-transcript-derived, fixed deterministic, or caller-provided test seeds before composing transcript-KDF and directional frame facts. The v8 wire/parser replay certificate additionally composes that channel proof with exact PQ handshake/session parser admission, no-trailing-byte facts, wrapper completion, duplicate/future/stale replay fail-closed facts, same-role misbind rejection, and the transcript-as-HKDF-salt boundary. Lean-generated vectors now also exercise KEM RNG-source cases, duplicate/future replay-admission cases, same-role role-misbind cases, bounded initiator/responder `SecureSession` frame sequences through production send/receive, raw ciphertext emission, raw open/decrypt paths, real `PqTransport::upgrade_outbound` / `upgrade_inbound` completion outputs, the shipped `network::pq_transport` plus `NativePqTransport` wrapper completion outputs, and schema-v8 production channel-certificate rows checked against pq-noise/network/native Rust constants. Formal-core also binds both pq-noise and legacy network ML-KEM encapsulation sites so `random_encapsulation_seed` must precede the supplied-seed encapsulation helper. The legacy secure channel derives separate initiator-to-responder and responder-to-initiator AEAD keys, and its KDF preimage labels, role-to-key mapping, nonce layout, counter overflow behavior, and failed-open receive-counter preservation are checked against an executable Lean model and focused production regressions. Network/PQ Noise trust-boundary frames use bounded postcard codecs (`HNW1`, `PNH1`, `PNS1`) rather than `bincode`.
  * Native discovery uses bounded `GetAddr`, `Addr`, and `RelayRegistration` coordination messages inside authenticated `HNW1` sessions. Address refresh rotates across connected peers; learned-address admission caps the pool globally and per IP, and only admitted endpoints are persisted or propagated. Learned one-off dials rotate across candidates, deduplicate active attempts per endpoint and IP, share retry backoff across ports on one IP, restore cooldown when a one-off session disconnects, and enforce connection timeouts. Cached startup reconnect targets are also deduplicated by IP, with configured seeds preferred over cached ports; explicit operator endpoints remain endpoint-addressed. Only the transport-observed IP plus a claimed listening port may define a self-registered public endpoint. The unsafe local topology RPC reports direct sessions; it does not imply DHT-wide graph knowledge.
  * Node identity records store optional PQ session keys as protocol metadata; registrations provide PQ bundles through native governance/release tooling when that surface is reintroduced.
* **User layer**:

  * Surprisingly little: within the shielded protocol, we can get rid of *per-input signatures* entirely and instead authorize spends by proving knowledge of a secret key in ZK; here we do it with hash/lattice PRFs rather than ECC.

So: signatures are *mostly* a consensus/network thing, not something you see for each coin input.

---

### 1.2 Key exchange / encryption

For note encryption and any “view key” derivation:

* Use **ML-KEM-1024 (Kyber, FIPS 203)** as the KEM to establish shared secrets. ([NIST][1])
* Use a standard AEAD like **AES-256-GCM** or **ChaCha20-Poly1305**:

  * Symmetric is already “quantum-ok” modulo Grover; 256-bit keys give you ~128-bit quantum security.

Design pattern:

* Each address has a long-term **KEM public key** `pk_enc` and an explicit `crypto_suite` identifier.
* For each note, sender:

  * encapsulates to `pk_enc`,
  * runs a KDF on the shared secret plus `crypto_suite` to get the AEAD key and nonce,
  * authenticates `(address_version, crypto_suite, diversifier_index)` as AEAD AAD.

This is a direct note-encryption analogue built on ML-KEM instead of ECC.

---

### 1.3 Hashes, commitments, PRFs

To avoid any discrete-log assumptions:

* **Conventional, typed hashes**:

  * Non-transaction consensus identities retain their version-owned conventional-hash types; a digest from one domain or width is never interchangeable with another.
  * Rejected V6/Epsilon descriptors used exact domain-framed SHAKE256-448 outputs for commitments, nullifiers, Merkle nodes and roots, ciphertext hashes, intent, balance, and transaction identities. Those domains are historical fixtures, not successor authority. Fresh test-only `HX448C02` compares two conventional 448-bit semantic registries while preserving policy, oracle, and attestation as direct live-compatible 384-bit fields; neither diagnostic profile is selected. Proof commitments and Fiat--Shamir for any successor must use conventional SHA-512/SHAKE at profile-fixed widths.
* **No field-friendly hash authority**:

  * Poseidon/Rescue-style relations remain useful historical experiments, but no Poseidon digest can authorize successor semantics, statement binding, consensus identity, or a proof transcript.
  * Every selected conventional-hash message bit and output bit must be constrained inside the proof and linked to its typed source or fixed frame constant. Host-side recomputation alone is not a relation.

Commitments:

* **Hash-based commitments** everywhere with versioned, typed conventional digests. Rejected V6 registered SHAKE256-448 frames and older BLAKE3/BLAKE2b/Poseidon constructions remain version-specific historical surfaces; the final registry is allocated only after compiled profile selection.
* **Note commitment tree**:

  * Same conceptual note-commitment tree throughout the stack, but using the global hash or the STARK hash consistently; no Pedersen, no Sinsemilla, no EC cofactor dance.

PRFs:

* All note identifiers and nullifiers are derived with explicitly framed keyed hashes. The following untyped notation is conceptual, not a successor byte grammar:

  * `sk_nf = H("view_nf" || sk_view)`
  * `nk = H("nk" || sk_nf)`
  * `nullifier = H("nf" || nk || note_position || rho)`

No group operations anywhere in user-visible cryptography.

STARK verifier parameters (hash function choice, query counts, blowup factors, field extension) are protocol-release parameters, not live runtime knobs. The transaction-proof family is also version-owned: `protocol/versioning` and `protocol/kernel/src/manifest.rs` must commit the exact backend before it can carry authority. Production transaction-proof routing currently accepts no binding, so the accepted production frontier remains empty. The current fail-closed implementation candidate is HGV8RP03/SMZ9 with a 122,863-byte maximum proof projection; the capability registry still returns `None`. `HGF6ST01`, `HGF6ST02`, `HGF6HR02`, `HGR6RM02`, and `HGV6PB02` are rejected historical candidate identities and may never be reinterpreted. The direct SmallWood Boolean adapter is outside the smallest-proof lane after its source-static hash-only relation projected to at least 1,258,569 engine rows and about 75.6 MB under the widened wire formula. Historical `HX448C02` is an 869-byte scalar diagnostic with 125 seven-byte limbs and 109 M4 words. It compares mixed unkeyed BLAKE2b-448/SHAKE256-448 with split SHA3-512/SHAKE256-448 on the same intended semantics, preserves three live-compatible 48-byte stablecoin authorities without reinterpretation, and mirrors lifecycle admission relative to a caller-supplied whole manifest and height. Its same-source M4 graph now emits 20 local non-hash, seven transaction hash-link, and nine consensus-state constraint groups over 109 statement plus 50 state words, including expected/provided manifest-root and height equality and lifecycle/freshness/cap predicates. Whole-manifest recomputation, selected-entry membership, policy-identity recomputation, and consensus authentication of the expected root/height remain explicitly outside the graph; aggregate scalar-to-M4 execution is absent, its M4/DCE geometry is uncompiled, and it allocates no production identity. `HX448C01` is retired. The retained V4/Gamma object is historical evidence with this geometry:

* `DirectPacked64CompressedLevel5`;
* 78 public fields, 241 raw witness rows, 699 LPPC rows, packing factor 64, degree 8, and 890 constraints; and
* a SHA-512 Level-5 transcript with canonical rejection sampling and a radix-2 DECS domain.

The retained V4 SmallWood relation is historical evidence, not production authority. The compact SmallWood engine is reused by the fresh HGV8RP03/SMZ9 candidate; V2/Beta and V3/Beta remain compatibility code, and V4/Gamma retains its prover, parser, mutation tests, and exact-map evidence without supplying successor authority. Admission remains fail closed until the HGV8RP03 statement, relation, proof wire, verifier, complete-ZK/security evidence, lifecycle, and release manifest all agree.


The legacy verifier fail-closes on canonical Goldilocks words, the first valid nonce, exact proof shapes, distinct DECS opening indices, the full PCS/PIOP transcript, canonical wrapper and public-input surfaces, V4/Gamma profile binding, committed private rows, and all generated exact-map roots. Its retained profile uses `rho = 5`, five PIOP openings, `beta = 2`, `N = 2^20`, 23 DECS openings, `eta = 5`, and zero grinding. The machine-checked conditional actual-parameter bound is `262.3777366` interactive bits. In the ideal finite-QROM calculation it is about `130.7927741` bits at `2^64` global quantum queries and has about `0.1443083` failure probability at `2^128` queries. These are model results, not a composed production claim: the conventional-hash relation, complete zero knowledge, concrete hash reductions, and compiled-verifier refinement remain incomplete. No end-to-end counterfeit proof is recorded. The retained 384-bit Poseidon2 semantic digest separately has a generic quantum collision limit near `2^128` queries; that is a component limit, not a SmallWood forgery. The 524,288-byte parser cap is not a measured V6 proof limit. Historical 64- and 128-lane measurements remain benchmark evidence only.

This retained radix-2-subgroup profile is not complete zero knowledge.  DECS leaf `163840` evaluates at Goldilocks point `64`; after the LVCS row rotation that point is committed data column `41`, not a random coordinate.  If that leaf is among the 23 openings, `subset_evals` discloses coefficients 5 through 68 of a packed witness polynomial, and the five ordinary PIOP openings form an invertible Vandermonde system for coefficients 0 through 4.  The resulting observation matrix has rank 69 of 69 and recovers all 64 packed witness values.  The fixed leaf is included with exact probability `23 / 2^20`, which is non-negligible. This is a concrete witness-privacy failure, not a proof-soundness forgery. The strict QROM target uses 64-byte tapes, adding 1,472 raw bytes for 23 openings; a 32-byte tape is insufficient because `Q_H^2 / 2^256` reaches one at `Q_H = 2^128` before constants or union terms.  The engine reserves inactive inner wire `SMZ1`: `Radix2DisjointCoset` selects shift 398 for the retained 398-point interpolation geometry; the prover and verifier keep sampled Merkle indexes separate from algebraic coset points; the prover samples one independent 64-byte tape for every committed leaf; and the index and tape enter the leaf hash while exactly 23 tapes / 1,472 bytes enter the opening.  Its parser rejects any other count and trailing bytes, and historical `SMW1`/`SMW2`/`SMW3` encodings retain their old behavior.  No active arithmetization, frontend, or consensus manifest selects `SMZ1`, and a later PIOP audit also found an accepted-prover/rejected-verifier view. This abandoned repair has no production authority and cannot be promoted through any rejected V6/`SWV6` binding.

The hostile proof-surface review also closed malformed-byte and stale-assumption classes around the retained SmallWood lane and compatibility decoders. Outer `TransactionProof` wrappers and SmallWood candidate wrappers exact-consume and require canonical serialization before backend/profile routing. Historical recursive verification retains bounded canonical parsing and pre-proof rejection checks for explicitly authorized test/offline compatibility only; production block validity cannot reach it because the manifest has no recursive-artifact range. No recursive proof or aggregate-construction helper can substitute for a successor's self-contained transaction proof.
The retained V4 wrapper uses an empty `auxiliary_witness_words` field, while historical V2/V3 replay fixtures retain their exact legacy encodings. Current-wrapper decoding rejects nonempty outer auxiliary words. This does not make the inner SmallWood opened-witness channel private; that channel is precisely where the independently reproduced complete-ZK leak occurs.

The conditional no-counterfeit formal slice is retained only as V4/Poseidon research evidence. `SmallWoodProductionConstraintRefinement` pins its 78 public-field indices, sparse tables, and nonlinear program, but still relies on an explicit canonical-semantic refinement assumption and Poseidon premises that cannot authorize a successor. Its generated 16-mask contracts, mutation vectors, and conditional supply composition remain useful negative and regression evidence. They do not refine the rejected 893-byte V6 statements or the 869-byte `HX448C02` diagnostic. No theorem maps arbitrary compiled successor acceptance, the deployed transcript, or the whole proof view into extraction, complete zero knowledge, and a composed QROM bound. Consequently the formal security-authority type has no deployed-end-to-end constructor and production routing remains closed.

### 1.4 Reference module layout

The repository now includes a standalone Rust crate at `crypto/` that collects the post-quantum primitives into a single API suiting the plan above. The crate exposes:

* `ml_dsa` – deterministic key generation, signing, verification, and serialization helpers sized to ML-DSA-65 (Dilithium3) keys (pk = 1952 B, expanded compatibility sk = 4032 B, sig = 3309 B).
* `slh_dsa` – the analogous interface for SLH-DSA (SPHINCS+-SHA2-128f) with pk = 32 B, sk = 64 B, signature = 17088 B. RustCrypto has not published a final `slh-dsa` crate yet, so the dependency waiver file tracks the newest RC until a final FIPS 205 implementation is available.
* `ml_kem` – ML-KEM-1024 encapsulation/decapsulation with pk = 1568 B, expanded compatibility sk = 3168 B, ciphertext = 1568 B, shared secret = 32 B.
* `hashes` - `hegemon-hash384` retains framed RFC 7693 BLAKE2b-384 bindings for versioned 48-byte compatibility identities, while `hegemon-hash448` owns typed 56-byte diagnostic primitives. V6/Epsilon SHAKE256-448 domains are rejected historical identities and are not live consensus or transaction authority. `HX448C02` separately compares mixed BLAKE2b-448/SHAKE256-448 and split SHA3-512/SHAKE256-448 while preserving the live stablecoin fields at exactly 48 bytes; it selects neither profile. The final producer, verifier, wallet, header, storage, reference, and formal types must migrate atomically under a fresh rules identity; no 32/48/56-byte digest is padded, truncated, or reinterpreted across profiles.

Fresh shielded transactions must remain self-contained proof-carrying cash. The wallet creates one canonical zero-knowledge proof; peers validate it before relay; miners include the same proof bytes; and fresh nodes validate history from canonical blocks without trusting a block producer, cache, proof sidecar, receipt, or aggregate. Local batch verification is permitted only as an optimization that produces the same accept/reject result and never replaces any transaction proof. The abandoned Binius leaf/aggregate proposal and standalone SHAKE/Binius selection violated or failed this authority, privacy, or security boundary and have no production status. No current architecture qualifies. The `HX448C02` scalar oracle and same-source M4 lowering now express its local hash, non-hash, and state-equality/lifecycle surface, but the four manifest/consensus authority predicates, executed aggregate parity, and compiled geometry remain absent. The retained M4/BaseFold PCS separately opens `RS(message)[x]` and `RS(mask)[x]`; the sealed exhaustive certificate gives conditional total-variation distance one, a public-only simulator lower bound of one half, exact hit probability `319 / 2^20`, and an E384 `q=319` serializer-plus-direct-mask projection of 1,579,520 bytes. E512 does not repair the topology.

The bounded challenger tournament still selects no winner. CFW26 HVZK-WHIR is the strongest theorem-level complete-ZK direction, but its ready-made R1CS route requires odd characteristic and its printed Construction 11.4 has an unresolved coefficient conflict and a typed succinct-linear-form mismatch. No official erratum authorizes either plausible repair. Merged Plonky3 implements only the hiding PCS and explicitly leaves that Section 11 reduction out of scope; it does not provide Hegemon's R1CS-to-code reduction, canonical wire, conventional-hash instantiation, or verifier refinement. Conditional one-level strict-QROM source screens serialize to 206,992 bytes for E384 and 232,768 bytes for E512 at `q=130`, with no ZK cost. The direct BCS statistical-ZK term at lambda 512 is only 114/115 bits for those committed-unit floors; byte-aligned lambda 576/568 plus recomputed geometry is required before charging the still-null IOP/RBR, concrete-hash, grinding, semantic, consensus, and refinement terms. LaZer Pack's roughly 110 KB paper headline is not the same relation or a retained artifact, its located appendix argument is classical-ROM/heuristic rather than a finite-QROM proof, and even a favorable measure-and-reprogram composition requires at least a 261-bit Fiat--Shamir challenge parameter and a challenge set of at least 260 bits before the missing interactive-PoK bridge. The primary-source hash audit likewise finds no production-selectable 15-role suite among current BLAKE2b, SHA3/SHAKE, KMAC, and HMAC options: the located reductions fail an applicable concrete-QROM bridge, key premise, or strict multi-user margin. The smallest byte-aligned idealized width screen is a compatibility-preserving 953-byte/137-limb SHA-512-left400 experiment with 204 compression calls before stablecoin constructors and 512 bytes of secret material. It is not a selected construction: its exact low-budget semantic slice assumes tagged concrete SHA-512 is a QRO, the oracle and attestation source grammars remain undefined, and the proof-leaf hiding, PCS/IOP, Fiat--Shamir, history, complete-ZK, and refinement terms are absent. Production remains fail-closed until one fresh identity binds an exact compiled relation, complete-ZK construction, composed-PQ128/QROM certificate, native/formal refinement, mutation/restart artifact, measured unchanged proof, and release manifest. The first tag-release authorization command byte-pins the complete reviewed workflow, exact-invokes the empty source-registry successor gate with `--require-authorized`, and precedes the isolated workflow-policy and authorization regression suites, so the current checkout cannot publish a release; those fixtures establish only fail-closed byte and policy mechanics.

The historical, rejected full-maximum-M4 SHAKE256-400 experiment changed only the proof Merkle and Fiat--Shamir digest width from 64 to 50 bytes. Its source-bound rate-3 run used the earlier incomplete 853-byte/83-permutation relation and three independent honest-prover transcripts; the canonical envelope is **1,344,828 bytes** (`3 * 448,224`). Restart verification, exact consumption, proof/statement/truncation/trailing mutations, and fresh-forgery replay reject as required, but the experiment omitted both fixed 2,147-byte ciphertext hash calls from the relation. Its 133.332424-bit arithmetic screen does not establish composed strict PQ128, and complete adaptive zero knowledge remains unproved. The artifact is negative evidence only; it is not a frontier point, V6 measurement, parser cap, or release profile.

The first isolated executable prototype fixes the `HEG-S4V2` native-asset Pay1x2 core: one input, one recipient output, one mandatory owner-authorized change output with a fresh recipient diversifier, a hidden depth-32 path, 61-bit monetary bounds, 384-bit spend-secret/rho/randomness inputs, a nonzero nullifier and active commitments, exact conservation, and public anchor/nullifier/output-commitment/fee bindings. Its scalar SHAKE256-448 workload is 37 semantic invocations, 5,153 absorbed bytes, and exactly 40 Keccak-f[1600] permutations. The exact 478-byte `HGS2` adapter binds statement/circuit/crypto/backend/profile identity, fixed activity shape, two ordered SHAKE256-448 ciphertext hashes, a typed SHAKE256-448 binding of the chain id, genesis block id, and rules hash, and a SHAKE256-448 balance tag derived from public monetary fields. A prospective Kernel V5/Delta family-1/action-7 projection fixes counts, ciphertext sizes, native balance slots, zero value balance, absent stablecoin/candidate data, the network binding, and the HGS2 binding digest. The composed verifier exact-decodes `HGSP`, performs that authoritative action/network projection, rebuilds the public vector, and exact-consumes the direct proof. The full binary circuit observes every HGS2 byte in Fiat-Shamir and compiles to 1,883,192 rows. The ordinary precommit layout produces a 380,496-byte proof; the all-private baseline reduces it to 350,800 bytes, and the Luna co-commit layout reduces it to 309,072 bytes without changing the relation. The verified terminal-message optimization then commits and serializes the canonical inverse-NTT terminal message instead of its redundant rate-expanded codeword and deterministically reconstructs the latter in the verifier under the identical Gao-Mateer domain. Its full supervised run produced **272,176 proof bytes and a 272,188-byte envelope**, 36,896 bytes (11.94%) below the previous frontier, while every frozen relation, composition, envelope, mutation, carry/range, exact-consumption, and fresh-forgery gate passed. Fresh proofs over forged ciphertext-hash, network-binding, and balance-tag fields raw-verify against their forged statements but all reject against the original authoritative action/network. This validates the relation, action-composition, and byte topology, but upstream's nonqualifying 96-bit/SHA-256/GF(2^128) profile authorizes nothing. The target remains SHAKE256-512 proof hashing, a compact binary/base-field commitment representation with sufficiently wide algebraic challenges, complete zero knowledge, and a checked composed post-quantum result of at least 128 bits.

The next cumulative wire profile replaces every full Merkle layer plus independent branches with a canonical compact frontier derived solely from sorted Fiat-Shamir query indices, serializes each distinct leaf once, and restores original query multiplicity only after root authentication. It then omits each FRI leaf scalar already fixed by the preceding authenticated fold claim; the verifier reinserts that claim at the query-derived offset before hashing the complete leaf and repeating the unchanged equality and fold checks. The compact-frontier run measured a 249,532-byte envelope, and the verifier-known-value run reduced it to **244,240 proof bytes plus the 12-byte envelope**, 35.81% below the original full-relation envelope. Every frozen gate passed. This remains prototype-only evidence under the same nonqualifying profile; no recursive wire compatibility or strict-security claim follows from the standalone measurement.

The native-word M4 experiment removes the scalar Booleanization bottleneck for the specialized Pay1x2 core. One main circuit, with no numbered chip calls, binds that experiment's 2,448-byte witness and 478-byte public statement while inlining 40 Keccak-f permutations. It compiles to 24,160 native AND constraints in a `2^15` committed tier. Cumulative transparent-wire compression measured 65,440 raw proof bytes and a 65,452-byte direct envelope under upstream's nonqualifying 96-bit/SHA-256/GF(2^128) profile. This is neither the complete Hegemon transaction relation nor a production frontier point: it omits the maximum 2-input/2-output surface, four-slot conservation, stablecoin branches, private-authorization variants, and exhaustive activity-mask coverage, and it is not zero knowledge. The production-frontier gate admits no size result without independent source-bound certificates for that complete relation, exact binding, complete ZK, composed PQ128/QROM, retained exact artifacts, and Lean/native refinement. Its accepted frontier is currently empty.

The strict algebraic scaffold keeps committed symbols in the pinned GHASH field `B128 = GF(2)[X]/(X^128+X^7+X^2+X+1)` and defines the real challenge field `E384 = B128[Y]/(Y^3+Y+1)`. Executable tests cover the cubic Frobenius irreducibility witness, exact multiplication/inversion/serialization, B128-to-E384 lifting, coefficient-lane reconstruction, and multilinear folding. Three componentwise B128 samples are explicitly rejected as a substitute because their direct product has zero divisors. The first type-separated IOP seam now fixes committed symbols to B128 and challenges/claims to E384, samples each E384 challenge from exactly 48 framed SHAKE256 bytes, and runs an exact-consumed transparent sumcheck over three B128 coefficient lanes. Its serializer-derived toy wire is `16 + 48*N + 64 + 96*log2(N)` bytes and is 464 bytes at `N=4`; it transmits the entire table, so this is an interface KAT rather than a compact opening. This scaffold is not a strict backend: pinned BaseFold/FRI is binary-tower-only, and every E384 fold or opening not reconstructed from authenticated B128 coefficient lanes costs 48 bytes. A binding and hiding mixed-field vector PCS plus degree, ZK, and QROM proofs remain mandatory.

The follow-on scalar low-degree kernel makes the BaseFold wire itself exact without making it production. It applies the pinned Gao--Mateer B128 Reed--Solomon encoding, folds under true E384 DP24 challenges, keeps the initial opening in B128, authenticates each later value as three ordered B128 lanes, consumes caller-supplied independent 64-byte tapes, samples queries canonically without replacement, and serializes one sorted/deduplicated leaf union plus the unique compact Merkle frontier per layer under SHA-512. The retained M4 tree depths are `13,18,20,11` for inputs and `16,12,9` for FRI. `q=319` is only the conservative with-replacement count for the historical 264-bit component target; exact distinct sampling reaches that target at q318, while q310 is only an incomplete-ledger composed->128 scaffold. At q310, fixed synthetic roots project to 1,528,928 bytes before framing, relation masks, complete-ZK repair, QROM composition, or production binding. This is not a transcript-independent lower bound, proof measurement, production query count, or authority for the local 524,288-byte screening cap. More fundamentally, systematic leaf zero gives the scalar PCS a TV-one complete-ZK counterexample. Diamond ePrint 2025/1015 Construction 4.1 runs DP24 setup on `ell+1` and appends `kappa=gamma*2^vartheta` random coefficients before virtual combination, sumcheck, and FRI, so a source-faithful ZK BaseFold repair is dimension-doubling unless the exact compiler mapping proves a smaller unmasked `ell`; apparent n16 slack is not zero-overhead evidence. The isolated kernel remains unreachable from consensus. The retained serialized one-level Ligerito transcript has also failed an exact rank gate: its mask image has B128 rank one against rank-three same-relation witness observations, hence conditional TV one. The only remaining Ligerito screen is a replacement interactive MIOP with a new additive binary zk-MCS and whole-view simulator after exact scalar-to-M4 execution; the two-adic KoalaBear/BaseFold VEIL proof-of-concept is not that backend, and no Pay1x2 or static model is a winner. A dependency-free one-level implementation now exact-serializes two fixed maximum-frontier E384 grammars: 136,048 bytes at `q=64` and 208,400 bytes at `q=132`, both with a 2 MiB oracle. Its 15 focused tests and pinned source checker pass, but the numbers are non-ZK source screens, not proof measurements or transcript-independent lower bounds, and all production capabilities remain false.

The pinned verifier already exposes the useful mixed-depth seam through `FRIParams::optimal_for_batch`, `CodewordSpec::log_lift`, and `FRIQueryVerifier::new_batch`, whose algebraic element is generic over `FieldOps<Scalar=F>`. The prover is not symmetric: `IPProverChannel<F>`, `FRIFoldProver`, and `MerkleIPProverChannel<F>` hard-code challenges, later codewords, commitments, and openings to `F`. A genuine B128/E384 live port therefore needs a separate prover element, E384 SHA-512 transcript serialization, E384 fold buffers, and three-B128-lane later commitments; the standalone scalar kernel does not patch the remote-git M4 dependencies. A degree-four E512 competitor does not remove that split while retaining B128 commitments, and its exact same-schedule floor is 1,763,232 bytes; widening the whole scalar raises the floor to 1,883,136 bytes and changes M4 packing. E512 is also disqualified.

Strict hiding is also extension-field typed. Any one-time pad, trace shift, dummy endpoint, Libra mask, or PCS masking scalar that hides an E384 transcript value must be uniform in E384, represented by three independently committed B128 coefficient symbols; a single B128 scalar hides only a one-dimensional B128 subspace. In particular, two B128 dummy rows span at most a two-dimensional subspace of the three-dimensional extension, so an allowed E384 endpoint translation outside that span has disjoint support and distinguishing advantage one. Three B128-linearly independent weights are necessary for full endpoint coverage but are not by themselves sufficient for the correlated multiplication endpoint; that distribution and every later masking layer require an explicit rank/statistical certificate. Same-field B128 simulator estimates must never be reused as strict E384 evidence.

The alternative quadratic seam uses the pinned genuine field `GhashSq256b = B128[Y]/(Y^2+X*Y+X)` rather than a product of coordinates. A dependency-free prototype runs two domain-separated E256 transcripts over one real n15 B128 Merkle table and differentially checks arithmetic, inversion, folding, serialization, exact parsing, and query derivation. Its deliberately uncompressed q=264 full-path grammar is 257,808 bytes with a shared schedule and 512,544 bytes with independent schedules. These KAT sizes are not the rate-expanded compact-frontier model: they use one B128 symbol per leaf, 64-byte nodes, and complete paths. Pinned low-level FRI can fold E256 values by B128 twiddles, but every higher IP/IOP channel, BaseFold compiler, Merkle opening, and M4 entry point collapses committed symbols and algebraic challenges to one field type. Keeping 16-byte B128 input symbols therefore requires a genuine mixed BaseFold/PCS refactor with two-lane E256 later rounds; changing the whole backend to E256 would widen the original commitments and M4 packing. The seam proves arithmetic and transport only; shared queries do not square proximity error, independent schedules do not establish parallel extraction, and neither mode is binding, hiding, ZK, or strict-security evidence.

The characteristic-two sumcheck mask is now locally constructive. For a quadratic round polynomial `g_i`, it sends `q_i(X)=g_i(X)+Delta_(i-1)X+a_i+b_i X(X+1)` with fresh full-extension-field masks and updates `Delta_i=Delta_(i-1)r_i+a_i+b_i r_i(r_i+1)`. The mask basis spans exactly the kernel of `p -> p(0)+p(1)`, so the visible round polynomial is uniform on the required affine fiber; exhaustive GF(4) enumeration and B128/E384 differential cases give visible total variation zero. Canonical consistency reconstruction sends one E384 element for a linear round and two for a quadratic round, or `48*L+96*Q` bytes, with no explicit terminal delta. This is only round-view hiding: revealing the delta, omitting/restricting/reusing masks, or leaving the terminal unbound gives total variation one or a false-sum forgery. A committed global mask source, hidden terminal equation, PCS/FRI/Merkle simulator, outer composition, and QROM proof remain mandatory.

The published Diamond/DP24 degree-two route is an exact no-go for the byte target even though its algebra matches E256. Diamond proves ZK only for large-field BaseFold and leaves ZK ring switching and the higher PIOP open. A faithful n15 two-branch schedule with q=160 independent leaves per branch, 32-byte E256 values, 64-byte nodes, and 32-byte BCS salts requires a 227,392-byte shared input opening and a 1,172,480-byte declared-wire skeleton. Sharing the immutable root and union authentication saves 20,480 bytes, but intentionally reusing one query set does not square the proximity miss event. Therefore the low-rate compact E256 model requires a new high-distance, random-padding PCS and a new ring-switch/parallel-extraction theorem; it cannot inherit Diamond's byte or ZK result.

The strict proof transcript has a separate canonical context boundary. Before observing the public statement, both prover and verifier absorb the pinned backend revision, inline circuit identity, HGS2 statement/circuit/crypto/backend/profile IDs, SHAKE hash profile, exact B128 modulus/basis/serialization fingerprint, framed relation-source digest, and inverse-rate log. Wrong-rate and prospective-E384-context replays reject. This context makes a proof profile-specific; it does not upgrade the current B128 challenge sampler to E384. Raw upstream M4 verification, which can omit the context, is not a production entry point and must remain unreachable from consensus.

The first wrapped-M4 zero-knowledge experiment is explicitly rejected. Appending 128 satisfiable random AND rows produced a 317,312-byte proof with ordinary mutation gates passing, but all appended rows share five high address bits. A verifier point can therefore annihilate every appended-row contribution to the clear trace-evaluation functional; even the honest Fiat-Shamir bad-event estimate is about `2^-125.68`. The artifact was deleted and the measurement is ineligible. The next implementation must commit a full-rank mask before the challenged functional, prove the shifted-oracle relation inside the outer proof, fail closed on unsupported clear-claim rank, and supply a simulator/statistical argument for the maximum production relation.

The first pinned-source trace-claim masking patch is rejected. The M4 ring-switch transparent tensor does not sum to one: its sum is `eq_r_double_prime[0]`. Consequently, shifting the trace by a constant key changes the clear claim by `k * eq_r_double_prime[0]`, not by `k`; the old honest-prover equation fails for almost every transcript. Merely multiplying by that coefficient is also insufficient unless zero coefficients are excluded transcript-symmetrically. The replacement must bind the exact coefficient and guarantee it is nonzero with fixed-shape Fiat--Shamir sampling, or prove one grouped trace/precommit opening. No structural patch is a zero-knowledge result without a full simulator/composition proof.

The coefficient-aware replacement repairs that scalar equation but still fails a joint rank audit: inner messages expose `E=m+K`, while outer Spartan separately sends `P=<K,T_K>`, so the view reveals the matching witness functional (`a*E+P=a*m` in characteristic two). The selected source-level repair is to delete the component precommit claim and prove only the grouped relation `<K,T_precommit> + <V,T_private> = batched_sum - public_eval`. Exact B128 rank checks show this restores the clear-linear mask span for every accepted nonzero trace coefficient and predicts removal of one 16-byte scalar. An isolated patch now adds the missing cross-oracle Phase-A group, one aggregate wrapped-channel bridge, independent per-oracle masks and reduced evaluations, and leaves Phase B unchanged. The clean patch stack passes its source-static checker, but it is not compiled or executable evidence and remains weak-field mechanics rather than a complete-ZK or strict-security result. Exact event multiplicities, a joint BaseFold/FRI/Merkle simulator, outer Libra/Spartan endpoint hiding, nonlinear composition, abort-conditioned QROM analysis, and the strict mixed-field backend remain open. The fail-closed rank certificate and grouped source artifact are under `prototypes/standalone-shake256-binius/m4-zk-joint-simulator-audit/` and `prototypes/standalone-shake256-binius/m4-zk-grouped-relation-patch/`.

The executable refold/PCS model also keeps relation size and resource cost explicit. Its verifier-derived terminal checksum removes one redundant 96-byte message while preserving the transcript order. The resulting 112,784-byte Ligerito core is only a non-ZK Pay1x2/n14 model with unfrozen active-symbol provenance. An unfrozen n15 model reaches 117,488 bytes only with a 32 GiB encoded oracle and 133,200 bytes under a 512 MiB cap. The n16 model is 144,496 bytes with a 64 GiB oracle and 168,688 bytes under the cap. Its current global constant mask closes only one of three B128 witness directions at a fully active E384 residual coordinate; compact authentication changes no raw opening distribution. Three fresh coordinate masks repair only that local rank and add a gross direct source-structure floor of `96q+192` bytes before the missing constraint wrapper, authentication changes, or simulator. A separate strict n15 mixed-PCS screen charges canonical 64-byte SHAKE256-512 multiproofs and TensorSwitch's published first-level field-message floor. The initial one-B128-symbol leaf layout gives 146,656 raw bytes at rate `1/8`; exhaustive power-of-two leaf packing selects four symbols per leaf and reduces that lower bound to 136,496 bytes and the tree to about 64 MiB. This is still 12,428 bytes over the raw cap before recursion, masking, or ZK, and the simulator must hide all four revealed symbols per queried group. Charging a 32-byte salt per opened leaf raises the screen to 140,560 bytes and tree storage to about 80 MiB, but that salt size is not itself a ZK theorem. Rates `1/16` and `1/32` lower the paired-E256 grouped-and-salted first level to 117,088 and 99,328 bytes while growing one salted tree to 320 MiB and 1.25 GiB; both still lack parallel extraction, mixed-field ring-switch ZK, and full composition theorems. The former 56-byte SHAKE256-448 rows were a profile error—448-bit outputs are semantic digests, while proof commitments and Fiat–Shamir are 512-bit—and are not strict results. These corrected values remain no-go/model points, not proofs or frontier entries. The closest remaining research seam is two degree-two E256 repetitions over one B128 commitment, but its apparent 272-bit product requires an unproved parallel-RBR extractor and costs four B128 mask lanes per hidden logical value.

The random-high-coefficient branch now has both an exact fixed-matrix theorem and an executable failure result. For a fixed B128-linear observation matrix `Y=W_active*x+W_pad*r`, witness independence is exactly `rank([W_pad|W_active])=rank(W_pad)` and full uniformity follows from full row rank; the Lean model proves the corresponding finite-distribution facts and retains padding-reuse and zero-rank counterexamples. A source patch also fills every whole unused n15 B128 trace symbol with fresh randomness and feeds the identical buffer to the shift reduction and commitment, but the compiled active prefix is still unknown and current channels erase coefficient provenance. More importantly, the word-level shift is generally F2-linear rather than B128-linear, so the complete trace transcript needs a binary-basis observation sink and GF(2) rank audit rather than the earlier scalar-row shortcut.

The concrete PCS/FRI prototype uses SHAKE256-512 roots, true E256 folds, exact parsing, canonical Merkle frontiers, and exports every toy observation row. Its honest toy is 2,736 bytes, but the toy padding matrix has rank four while the joint matrix has rank eight and is not ZK. At n15, the separate-tree one-round q=33 topology is 118,192 bytes; the best combined-fold-tree layout is 89,744 bytes with unproved 32-byte salts. One fold is not a low-degree proof. Completing all fifteen degree-halving rounds has a 325,424-byte structural floor, or 387,427 bytes under the exact per-tree classical salt diagnostic, before the maximum-M4 PIOP, complete ZK, extraction, and QROM terms. STIR does not rescue the branch: the smallest complete theorem-shaped transport is 403,392 bytes, and even deleting every authentication node leaves 128,456 bytes, 4,388 over the raw cap. Published STIR also does not cover the characteristic-two additive, mixed B128/E256, two-branch construction. A formal product bound exists only conditionally: two history-conditional `2^-132` branch errors multiply over a fixed shared commitment, but the current protocol proves none of the required pointwise extraction, coin-independence, ROM, or QROM premises. The former 69,632/128,512 and 63,320/116,952 rows are precursor screens, not proof sizes. No candidate or frontier point results.

The transparent VOLE/MPC-in-the-head alternative was screened against the earlier purported maximum 83-permutation relation rather than the 64-bit word-AND count. That relation is now known to omit the two full ciphertext hashes and is not the V6 target. Even on the incomplete source, its 49,800 word-ANDs are 3,187,200 independent Boolean multiplications; pricing each word operation as one field multiplication produces an invalid 99,600-byte product-ring shortcut. The primary VOLEitH rate therefore gives 6,374,400 bytes. A Keccak-specific checkpoint construction reduces nonlinear state material, but the best strict source model is still 1,632,012 bytes at checkpoint span 12 and algebraic degree 243; replicating only the 5,368-byte private witness across the strict forest is already 171,776 bytes. VOLE/MPCitH is excluded from the compact backend unless a different proven witness commitment or VOLE generator invalidates those explicit terms.

The affine binding-vector shortcut is rejected for the same reason. A mask that simulates linear openings does not cover M4's nonlinear BitAnd relation; expanding a masked AND introduces three cross-term products per gate. Under the declared 28-GiB oracle cap, the best screened n15 joint trace/mask opening is 288,408 raw bytes and the two-E256-repetition variant is 280,056 bytes. Even an unsound model that deletes every terminal value is 72,472 bytes before completing the missing nonlinear, binding, hiding, and QROM arguments. The older 113,904-byte affine grammar is retained only as a negative-control parser fixture and is not a full-M4 point.

The scalar maximum-relation prototype now closes two earlier semantic holes before circuit compilation. Production value balance is fixed to zero; the two input and two output flags are exhaustively classified as nine accepted nonempty/nonempty masks and seven rejected masks; enabled stablecoin issuance must be nonzero; and the note commitment binds a private note-kind tag. Five explicit authorization modes restrict ordinary-note creation, zero-approval accumulator initialization, exact one-approval transitions, value-lock creation, and final threshold consumption, preventing a single-key transaction from minting an already-approved accumulator state. This is source-level oracle evidence only. The prospective fixed-slot action, authoritative stablecoin policy admission, M4 constraints, state transition, and formal refinement must all enforce the same grammar before activation.

The rejected pre-V6 maximum-relation composition used an 853-byte `HGF4ST02` statement and `FullProofBinding` v3 transport with a verifier-derived intent suffix. Its one-main/no-chip M4 source used a fixed 83-Keccak-f schedule. That source geometry omitted the two full ciphertext hashes, is not the later rejected 893-byte V6 diagnostic, and is neither a measurement nor a current candidate. Its stable-policy, mode, and finite-vector work survives only as historical semantic evidence.

A source-pinned allocation-free recount originally bounded that maximum M4 circuit at 47,188 to 65,336 hidden words. The live prototype now applies a relation-preserving packed-public decoder and cached balance values/selectors, replaces each Merkle mask/delta cone with one MSB select and derives the other child by XOR, exploits the exact five-mode one-hot partition to remove redundant SHAKE-frame mux gates, and validates one selected policy structure while preserving both current/next approval states. Four frozen patch-chain checkers and independent audits tighten the conservative syntactic upper to 60,788 words, at most 30,394 packed B128 symbols, and therefore at least 2,374 unused n15 symbols. That creates margins of 1,314 symbols over the conditional 1,060-row padding screen and 390 over the older 1,984-row full screen. These are source-static bounds, not compiled savings: upstream CSE may already remove part of the first duplicate graph, while fusion and DCE can change the realized selector, mux, and policy deltas. Until compilation freezes the exact hidden count and the scalar/M4 differential suite passes, n15, the actual tail, and every padding-capacity claim remain conditional; an n16 compile invalidates the n15 byte model.

The historical `Hegemon.FullShakeRelation` Lean model checks the 9/7 activity-mask table, fixed-slot and duplicate-nullifier negatives, 61-bit zero-value-balance conservation, nonzero enabled issuance, typed five-mode state transitions, lineage attacks, and the old 853-byte/56-byte grammar without manufacturing cryptographic certificates. Its finite bridge is useful regression evidence but is not arbitrary-input parser/scalar refinement and does not model the V6 statement or full 124-permutation schedule. The old n15 binding-vector and 37,296-byte proposal-only screens have no binding, hiding, simulator, or strict-security theorem and are not candidates.

Proof-size search is performed by the isolated local autoresearch controller under `prototypes/standalone-shake256-binius/autoresearch/`, never by production consensus. It keeps prototype and strict-security Pareto lanes separate, evaluates one reviewed Binius source patch at a time against the unchanged full Pay1x2 composed-verifier and mutation gates, and admits no strict result without an independently parsed exact proof artifact, complete zero-knowledge/QROM evidence, and two matching clean reproductions. Candidate code cannot alter the semantic closure or evaluator: trusted preparation applies a patch to a disposable pinned tree; compile and exact-binary runtime phases use separate default-deny-read/write Seatbelt profiles; all heavy runs are globally serialized and disk-gated. The historical sealed ledger remains byte-stable at the all-private and Luna points. A separately retained versioned trial admits the exact `iop-prover` terminal-message surface and records the verified 272,188-byte prototype envelope with a valid one-entry hash chain; the strict lane remains empty.

Later versioned trials retain the canonical compact-multiproof result and the 244,252-byte verifier-known-value scalar measurement. The current trial chain entry is `51c94235a189fcbf826f1fb387ccfb5bf78876d41bb90839619971346d0fb6ed`; the exact evaluated patch and campaign digests are stored beside it. The separately frozen Pay1x2 M4 padding-fiber measurement is 65,452 envelope bytes. Both are rejected geometry records; neither populates the production frontier or strict lane.

Everything derives deterministic test vectors using a ChaCha20-based RNG seeded via SHA-256 so that serialization and domain separation match the simple hash-based definitions above. Integration tests under `crypto/tests/` lock in the byte-level expectations for key generation, signing, verification, KEM encapsulation/decapsulation, and commitment/nullifier derivation.

### 1.5 External cryptanalysis cadence

Every time we tweak the parameter sets above—or annually even without code drift—we commission an external lattice/hash review as captured in `docs/SECURITY_REVIEWS.md`. Vendors receive `DESIGN.md §1`, `METHODS.md`, and the relevant source paths (`crypto/`, `circuits/transaction-core/src/hashing_pq.rs`, `circuits/transaction-core/src/poseidon2_constants.rs`) so they can re-derive the Poseidon/Poseidon2 constants and deterministic RNG taps we use for ML-DSA, ML-KEM, and SLH-DSA. Findings are logged using the JSON template in the same doc and each accepted change must reference that ID inside this file plus `METHODS.md`. This keeps the declared parameter choices in sync with the state of the art in lattice reduction and ensures that side-channel or collision discoveries are reflected in our primitives immediately.

The June 2026 degree-annihilation result for Poseidon-family permutations is now an explicit review family for Hegemon's Poseidon2-384 surface. The local artifact `docs/crypto/poseidon2_degree_annihilation_cryptanalysis.md`, generated by `scripts/analyze_poseidon2_degree_annihilation.py`, finds no practical break of the active Goldilocks width-12, rate/capacity 6/6, `x^7`, 8-full-round, 22-partial-round tuple under its conservative degree-budget model. That artifact is not external acceptance; future hash/circuit reviews must still cover degree annihilation, skipping-class, CICO-k, preimage, collision, sponge-mode, and SmallWood transcript adaptations for the exact deployed constants.

Fresh V8 relation work has a separate, non-authorized Poseidon2 candidate identified as `hegemon-p2w16-v1-114a4e7eb2684d29`. It uses Goldilocks width 16, rate/capacity 8/8, seven-field-element outputs, `x^7`, 8 full rounds, 22 partial rounds, the original Horizen width-16 internal diagonal, and the 2026/306-hardened external orientation `M4 ⊗ P4`. The versioned manifest `config/poseidon2-width16-v1.json` binds the complete tuple, matrices, canonical Grain constants, framing, KATs, provenance, and cryptanalysis dispositions. The additive implementation leaves the deployed width-12/V4 suite unchanged. Its one-permutation `14 -> 7` Merkle compression and canonical variable-length rate-8 sponge are eligible for relation integration only as candidate code: `production_authorized=false` is fail-closed, and exact-parameter external cryptanalysis plus composed SmallWood QROM/refinement review remain release blockers.

---

## 2. ZK proving system: single STARKish stack

Rather than BCTV14 → Groth16 → Halo2, we pick **one** family: hash-based IOP → STARK-style.

Properties:

* **Transparent**: no trusted setup (only hash assumptions). ([C# Corner][2])
* **Post-quantum**: soundness reduces to collision resistance of the hashes + random oracle, so Shor has nothing to grab; generic quantum search only affects the symmetric margin rather than creating a public-key collapse.
* **Self-contained**: every transaction carries its own proof; recursion, aggregation, receipts, sidecars, and caches may never become validity authority.

Concretely:

* Base field: a 64-bit-friendly prime like 2⁶⁴×k−1 suitable for FFTs and FRI.
* Prover:

  * CPU-friendly (no big-integer pairings).
  * Highly parallelizable (good for GPU/prover markets).
* Verifier:

  * Proof sizes remain larger than SNARKs. Historical V4/Gamma SmallWood runs measured roughly 87--118 KB depending on the pre-hardening relation and profile, but none implements a qualifying successor relation or complete zero knowledge. They are not production proof-size points. The rejected SWV6 parser has a 512 KiB safety ceiling; that ceiling is not a measured proof cap.

**Lesson from legacy pool migrations:** we do *not* change proving systems mid-flight if we can avoid it. We pick one transparent, STARK-ish scheme and stick with it, using recursion for evolution rather than entire new pools.

Implementation detail: the retained SmallWood V4 frontend materializes sparse linear constraints plus an explicit nonlinear expression/root program over Hegemon Goldilocks, but its Poseidon transition family is legacy and cannot authorize a successor. The direct conventional-hash SmallWood adapter is also disqualified by its source-linked Boolean row and wire geometry. A fresh frontend must compile the entire fixed 2-input/2-output, all-16-encoding, stablecoin, and all-authorization-mode relation together with every source-linked constraint for the selected conventional hash schedule into whichever Boolean-native engine wins the complete-ZK/PQ128 tournament. Host validation, a scalar oracle, and a list of named constraints are not substitutes for one executable aggregate relation and independently refined verifier.

#### 2.1 Algebraic embeddings that claw back overhead

The transparent stack above is heavier than Groth16/Halo2, but a few circuit-level embeddings keep it manageable:

* **Goldilocks-friendly encodings** - Express note and balance logic directly in the 64-bit base field while range-constraining all monetary values to 61 bits. This keeps arithmetic compact without allowing raw u64 values to alias after field reduction.
* **Permutation/Ishai–Kushilevitz style lookups** – MASP balance checks need large-domain comparisons (e.g., `asset_id` equality during the in-circuit sort). The retained relation demonstrates STARK-friendly permutation arguments, but V6 must re-establish the exact lookup and sorting constraints without borrowing Poseidon authority.
* **Batched range proofs via radix embeddings** – Instead of per-note binary range proofs, the retained transaction AIR decomposes bounded values into 21 shared radix-8 limbs (`3` bits each, boolean top limb) and reuses one limb region across note, fee, value-balance, and issuance rows. V6 must compile and refine the same intended monetary bounds before this becomes production evidence.
* **Folded multi-openings for recursion** – Recursively verifying child proofs requires many polynomial openings; batching them through a single FRI transcript with linear-combination challenges keeps the verifier time in the "tens of ms" bucket despite the larger STARK proofs.

None of these tricks negate the inherent bandwidth hit of transparent proofs, but they make the witness columns thinner and the constraint system shallower so that prover time and memory stay near the current baseline even with PQ primitives.

### 2.5 Formal verification and adversarial pipelines


Native DA sidecar upload admission is now represented separately in Lean: generated vectors check `da_submitCiphertexts`/`da_submitProofs` request-count caps, staged sidecar capacity with replacement semantics, proof binding-hash metadata, nonempty proof admission, exact proof-cap acceptance, and decoded proof oversize rejection against the production native helpers. A raw JSON projection layer now also checks representative DA upload request bytes against production serde_json, strict deny-unknown-field request structs, required-array handling, byte parsing, and admission first-failure order before staging. Persisted staged-ciphertext reload is also represented separately in Lean: generated vectors check that startup restores size metadata only from raw sidecar bytes whose hash matches the 48-byte sled key and drops malformed, oversized, hash-mismatched, or over-capacity local cache entries with fixed rejection precedence. Persisted staged-proof reload is now represented by its own Lean admission table as well: generated vectors check that startup restores only well-formed 64-byte binding-hash keys with nonempty, in-budget proof bytes while dropping malformed, empty, oversized, over-count, or over-byte local cache entries with fixed rejection precedence. These proofs do not prove RPC authentication, public exposure safety for unsafe methods, complete serde_json/base64/hex parser correctness, ciphertext/proof hash security or implementation equivalence, sled durability, DA sidecar availability, native tx-leaf proof soundness, or complete native-node equivalence.

Native sync semantic admission is now represented separately in Lean: generated vectors check capped served block ranges, missing-block request windows, zero-cap fail-closed behavior, saturating `u64` edges, inbound response block-count rejection, and representative raw wire ingress for requests, responses, malformed messages, and empty pending-action relays against the production native sync helpers. Production bindings additionally require inbound response-count admission to route through the generic bounded-request item-count helper before block sorting/import, and require non-genesis canonical rows served over sync to decode native action bodies and verify the decoded action root before response publication. Runtime pending-action relay admits only peer actions that exact-decode as `PendingAction`, satisfy embedded hash binding, pass route/state/byte-budget mempool validation, and are neither coinbase nor candidate-artifact actions; newly admitted relay actions are durably staged and rebroadcast, duplicates stop without forwarding, and bounded periodic rebroadcast covers still-pending peer-relayable actions so transient queue drops do not strand transactions on non-authoring peers. Those rebroadcasts are capped by both action count and serialized mempool bytes. A served sync response loads canonical blocks in height order and normally stops at the largest prefix that fits the soft encrypted-frame target, using exact allocation-free encoded-length accounting before publication; when the first block alone exceeds the soft target but fits the hard message cap, the response may retain that single block to preserve progress. It never loads all 256 possible blocks merely to truncate the serialized result. The loader may inspect one candidate beyond the retained prefix, and at most two response-building workers may run across all peers. This bounds that service-owned response-building surface to two retained wire prefixes plus at most one inspected block/loader temporary per worker. It is not a process-RSS bound: an individual admitted block remains subject to the existing block/message caps, allocator residency is not modeled, and concurrent import, replay, database, or reorganization ownership is outside this bound. Dead outbound sync requests expire quickly so catch-up traffic leaves queue headroom for live transfer relay without freezing on one dropped range. Mining startup also caps effective worker count against local CPU parallelism, reserves service headroom, and applies a default background-mining worker cap so shared testnet miners do not starve P2P, RPC, and sync-response workers even when an operator requests more mining threads than the node should use for background authoring. The sync block replay publication slice now derives decoded-row to raw-replay-row agreement from accepted block-action decode plus accepted action wire-replay projection before composing accepted bounded sync wire decode, response-count admission, accepted bounded-request item-count facts, and raw canonical publication, so synced raw block batches expose replayed supply, leaf-cursor, commitment-root, nullifier, and bridge replay-key facts while proving the admitted resource item count matches the response count and raw batch length. This proof does not prove SCALE codec correctness, PQ Noise transport security, arbitrary sync/block/parser internals, production construction of the wire projection from raw bytes, full PoW/header validity beyond the metadata projection helper, fork-choice convergence, peer honesty, network liveness, transaction propagation liveness, storage durability, allocator behavior, or complete native-node equivalence.

Native shielded-transfer state admission is now represented separately in Lean: generated vectors check known anchors, nullifier replay state, nonzero commitments, enabled stablecoin policy authorization, sidecar ciphertext availability, staged ciphertext size presence, staged size agreement, and rejection precedence against the production helper used by mempool and block transfer validation. The stablecoin authorization predicate consumed by that table is separately theorem-backed and vector-checked against the native protocol-manifest policy/oracle/attestation/lifecycle/freshness/bounds decision table, including fail-closed not-yet-enabled and retired policy records, so production import no longer accepts enabled stablecoin payloads through an unbound mutable authorization bit or stale lifecycle entry. This proof does not prove a complete replayed stablecoin policy-state writer, dynamic oracle freshness source, commitment-tree hash security, BTreeSet/BTreeMap implementation correctness, ciphertext hash security or implementation equivalence, DA durability, native tx-leaf proof soundness, recursive block proof soundness, or complete native-node equivalence.

Wallet note-ciphertext wire parsing is represented separately in Lean: generated vectors check the production crypto, wallet chain, and wallet DA parsers for expected wire lengths, exact consumption, active version `v3` admission, fixed ML-KEM ciphertext length, fixed chain container parsing, zero padding, canonical SCALE compact KEM length, memo overrun rejection, noncanonical compact-length rejection, trailing-byte rejection, and chain-to-DA projected parser summaries. Schema-v7 vectors also include chain/DA wrong-version rejection, an alternate valid same-summary/different-wire chain fixture whose projected DA bytes remain the production ciphertext-hash preimage, plus concrete decrypt-admission fixtures for valid decrypt, metadata mismatch rejection, wrong-recipient rejection, and KEM/note/memo malleation rejection. The Lean model now also proves that byte-bounded accepted chain wires have the fixed production chain-container plus compact ML-KEM length plus ML-KEM ciphertext length; the byte-bounded hypothesis is explicit because the formal `Byte` model is `Nat`. Wallet decrypt admission is modeled as metadata gates followed by an explicit crypto-authentication predicate, and generated vectors now check that model against production decrypt results rather than relying only on separate regressions. Decrypted plaintext plus recipient material is tied to the same abstract note-commitment relation used by spend authorization and active public output slots. `Hegemon.Privacy.Observer` separates full observer leakage from public metadata leakage and explicit batch/timing leakage: the metadata view keeps public inputs, parsed ciphertext summaries, and block/action placement while excluding raw ciphertext bytes, and the batch/timing view exposes active-output count, ciphertext count, summary count, block height, and action index as leakage. The observer world now also models local action metadata such as arrival-time-like and storage/mempool tags, and proves full observer, public metadata, and batch/timing projections ignore independently changed local metadata. `Hegemon.Privacy.CiphertextPrivacy` states the same-shape ciphertext privacy-game boundary over valid observer-chain worlds, preserving public shape/count/format facts, public metadata leakage, and explicit batch/timing leakage while leaving `wireIndistinguishable` as the explicit ML-KEM/AEAD/KDF/RNG premise for raw wire bytes. `ciphertext_privacy_game_unlinkability_reduces_to_raw_wire_indistinguishability` packages the modeled unlinkability reduction without new assumptions: equal public shape, equal public metadata, equal batch/timing leakage, and explicit raw-wire indistinguishability. `ciphertext_privacy_game_boundary_facts` packages that deterministic boundary with explicit proof-system zero-knowledge, wallet metadata hygiene, timing/batching policy, and network metadata policy assumptions, and proves the observer, public metadata, and batch/timing projections ignore private witnesses, prover randomness, and local action metadata once public wire data is fixed. `ciphertext_privacy_game_secret_resampling_boundary_facts` strengthens this into an unlinkability-style resampling theorem: independently replacing the left and right private witnesses, prover randomness, and local action metadata preserves public metadata leakage and the explicit batch/timing projection while keeping all cryptographic and policy assumptions first-class. `ciphertext_privacy_game_open_assumption_boundary_facts` packages the deterministic public boundary, secret-resampling boundary, raw-wire-excluded public-leakage package, same-wire full-leakage discharge, raw-wire indistinguishability, proof-system zero-knowledge, wallet metadata hygiene, timing/batching policy, and network metadata policy into one theorem-backed review surface. `Hegemon.Privacy.NativeObserverSurface.native_tx_leaf_active_output_ciphertext_boundary_binds_projected_da_hash` now composes active native observer rows with the projected-DA boundary and an explicit hash-match predicate, so the selected projected DA preimage is tied to the public ciphertext-hash row without pretending Lean has proved BLAKE3 or hash implementation security. `Hegemon.Privacy.NativeObserverSurface.native_tx_leaf_ciphertext_privacy_game_active_output_slot_selects_same_public_summary` composes that game with active native tx-leaf output-slot binding: both game worlds select the same public active-output rank and parsed summary, carry the same statement/proof-bound commitment and ciphertext-hash metadata, preserve batch/timing leakage, and still expose raw wire indistinguishability as the open crypto premise. `native_tx_leaf_ciphertext_privacy_game_selected_output_wire_da_commitment_boundary` additionally composes both selected game worlds with the byte-bounded chain-wire and projected-DA boundary, carrying fixed wire length, fixed DA preimage length, public/statement/proof-binding ciphertext rows, native ciphertext-hash/payload-hash/output-count gates, and explicit ML-KEM, AEAD, KDF, RNG, and raw-wire indistinguishability assumptions. `native_tx_leaf_ciphertext_privacy_game_decrypts_selected_output_to_statement_commitment` further composes the selected row with wallet decrypt success and plaintext-to-commitment binding, proving a recipient-decrypted selected output reconstructs the exact plaintext-derived commitment carried by public shape, statement preimage, and proof-binding rows while keeping crypto authentication and raw-wire indistinguishability explicit. Focused regressions check version-gated wallet chain/DA/crypto-format ingress and chain/DA encoding, full-view decrypt-to-witness commitment equality, recipient-decrypted wallet bundle/native tx-leaf commitment and ciphertext-hash consistency, same-plaintext same-recipient re-encryption freshness, same-public-summary-shape re-encryption under changed chain/DA wire bytes, independent chain/DA byte-oracle mutation coverage, and sidecar arrival-time independence through semantic hash, materialized replay rows, consensus transaction observer fields, and DA blob/root projection. This proof does not prove ML-KEM security, AEAD confidentiality, ciphertext-hash security, Poseidon2/BLAKE3 hash security, simulator zero knowledge, timing or batching privacy, or complete wallet/native-node equivalence.

The local metadata refinement extends that privacy boundary without changing the shipped hot path. `Hegemon.Privacy.Observer` now models local action, address-cursor, wallet bookkeeping, and PQ peer/connection/relay counters, proves observer/public-metadata/batch-timing projections and valid observer-chain surfaces ignore independent changes to those fields even when resampled together with private witnesses and prover randomness, and `Hegemon.Privacy.CiphertextPrivacy` carries the wallet-bookkeeping surface through the open-assumption privacy-game package. The modeled wallet bookkeeping fields cover sync height/hash tags, ciphertext cursors, tracked-note generations, pending status and recipient-memo tags, and submission timestamps. The production regression `pq_connection_info_and_relay_config_do_not_change_wire_or_consensus_payload_projection` checks that changed `PqConnectionInfo` and `RelayConfig` sentinel metadata do not change consensus-carrying `WireMessage::Proto` bytes or decoded payload projection and do not appear in those byte projections. This narrows local wallet and relay metadata leakage; remote peer topology, network timing, batching privacy, raw-wire indistinguishability, and simulator zero knowledge remain explicit assumptions.

The release formal-core gate also runs an independent chain/DA ciphertext byte-oracle mutation corpus over malformed, truncated, trailing, noncanonical compact-length, overrun, padding, deterministic-noise, and mutated-valid note ciphertext wires.

Transaction note-commitment input layout is represented separately in Lean: the model fixes domain tag `1`, the 18-limb absorbed preimage, the order `value, asset_id, pk_recipient, rho, r, pk_auth`, and the 8-byte big-endian field-limb encoding. Generated vectors check the shared production helper used by the core commitment, SmallWood frontend, wallet plaintext export, and disclosure prover. Admission rejects noncanonical real asset ids, including the balance-slot padding sentinel and its reduced field alias.

Private multisig authorization is modeled as a shielded accumulator-note transition, not as public signatures, threshold signatures, or MPC. The existing hidden `pk_auth` commitment slot can bind private policy material before predicate authorization begins. Each approval consumes a private accumulator note plus a private signer capability note, advances only the exact `(account, policy_root, spend_intent)` accumulator, and is one-shot through the signer's private approval nullifier. The final spend consumes the value note plus the accumulator note and accepts only if the private accumulator matches the exact account, policy, and intent and the private approval count reaches the private threshold. `Hegemon.Transaction.PrivateMultisigAccumulator` proves the valid approval, duplicate signer rejection, wrong intent/policy rejection, below-threshold rejection, exact-threshold acceptance, final intent mismatch rejection, exact-intent one-shot approval fact, and the fact that a final spend witness contains no signer long-term secret; generated vectors are checked against a pure Rust conformance module. This is a formal authorization semantics slice and does not claim deployed AIR/SmallWood witness extraction, concrete hash binding, or wallet UX integration is complete.

Transaction nullifier input layout is represented separately too: the model fixes domain tag `2`, the one-block six-limb absorbed preimage, the order `prf_key, position, rho`, and the 8-byte big-endian rho encoding. Generated vectors check the shared helper used by the core nullifier function and SmallWood frontend. Primitive Poseidon2 and PRF security remain explicit assumptions.

Transaction proof-wrapper admission is represented separately in Lean: generated vectors check exact/canonical wrapper admission, SmallWood backend routing, proof/public-input presence, canonical field-vector validity, wrapper balance-slot agreement, and verifier-result ordering. Raw wrapper vectors cover canonical, trailing, truncated, malformed, invalid-backend, and top-level/public-nullifier drift cases. Candidate-wrapper vectors cover the retained legacy decode rules, empty outer auxiliary words, and fail-closed malformed or empty proof bodies. The exact production map proves its equation families; reaching canonical transaction semantics additionally requires the explicit `ProductionSmallWoodCanonicalSemanticRefinementAssumption`. Parser internals and cryptographic proof-system soundness remain explicit.
Successful public/serialized input binding is lifted into canonical verifier-field facts in Lean: merkle root, fee, signed value balance, input/output flags, balance-slot assets, and stablecoin payload fields are carried through the canonical SmallWood verifier boundary. The exact production-map theorem then ties those fields to both sparse linear tables and all nonlinear families under the explicit deployed proof-system soundness boundary. This does not prove primitive hash security, STARK/FRI/PCS soundness, arbitrary parser/compiler semantics, or complete native-node refinement.
Spend authorization is represented separately in Lean: successful authorization forces public input flags, public nullifiers, and private spend witnesses to have matching lengths before indexed slot facts are used. Active slots expose note-opening, authority, nullifier, and Merkle-membership facts; inactive slots expose zero public nullifiers. The native tx-leaf wrapper uses a Lean/vector-checked compact-nullifier projection before statement hashing and SmallWood verifier-field construction. V4 exact-map evaluation covers the input spend, authorization, value-range, and Poseidon-transition families, so the accepted SmallWood theorem no longer assumes spend authorization as a separate semantic conclusion. Primitive hash security, deployed proof-system soundness, wallet custody, and complete native-node refinement remain explicit boundaries.

Transaction proof-statement binding is now represented separately in Lean: generated vectors check the exact `binding-hash-v3` message bytes, the two chunk-domain-separated BLAKE2 preimages, stablecoin public fields, balance-slot row encoding, bad balance-slot count rejection, and the padding-collision distinction against `protocol-shielded-pool` production helpers. This proof is scoped to the shielded verifier binding hash; `balance_tag`, `circuit_version`, and `crypto_suite` remain bound by the public-input/statement-hash/receipt/tx-leaf gates. It does not prove BLAKE2 security or implementation equivalence, BLAKE3 statement-hash security, STARK or SmallWood proof-system soundness, backend verifier implementation correctness, or complete Rust refinement.

Serialized public-input and proof-digest preimages are covered by the statement-hash vector family: Lean emits representative normal and stablecoin verifier-input preimages plus the proof-digest domain, SmallWood backend wire byte, and exact proof bytes. Rust compares those bytes against production preimage helpers before hashing. This does not prove postcard implementation correctness, BLAKE3 security, or proof-system soundness.

Native action wire-replay projection is now represented separately in Lean: generated vectors check decoded `PendingAction` ciphertext hash/size counts, materialized ciphertext count, ciphertext hash and size equality, and inbound bridge replay-key projection against the production helper called by materialized planning, root preview, memory replay, and canonical-index rebuild before replay rows are derived. Canonical-index rebuild threads the checked leaf cursor, nullifier set, and inbound replay set across canonical blocks while decoding, materializing, projecting, and appending one block's actions at a time. This preserves canonical row bytes and order while preventing decoded actions, wire steps, materialized payloads, or projection clones for the full chain from being simultaneously live; sidecar size/hash drift still cannot reach ciphertext archive or index row derivation through a weaker fetch path. The completed rebuild plan remains intentionally chain/output-sized because the atomic replacement transaction consumes all canonical rows. This proof does not prove SCALE decoder correctness, BLAKE3 ciphertext-hash security or implementation equivalence, bridge receipt soundness, replay-key hash derivation, or complete raw-action replay equivalence.

Native block-artifact binding admission is now represented separately in Lean: generated vectors check decoded tx-leaf/action nullifier, commitment, ciphertext-hash, input/output active-count, version, fee, balance-tag projection, receipt statement-hash, public-input digest, proof digest/backend-profile, and ciphertext payload-hash agreement, plus candidate artifact DA-root, recomputed DA chunk-count, tx statement-commitment, and verified recursive state-root agreement against the production helpers used during native recursive artifact verification. Native mined import, announced import, and canonical branch replay now all run this artifact gate before artifact-bearing effects can be committed, persisted as winning branch state, or applied to replay memory, and the artifact transaction builder consumes ciphertext bytes from the same canonical sidecar materialization helper used by replay planning before tx-leaf artifact construction. `Hegemon.Native.TxLeafCanonicalSurface` also packages accepted native tx-leaf/action equality admission with assumption-free canonical statement/proof facts, and the fuller `native_tx_leaf_binding_and_canonical_surface_full_statement_artifact_facts` theorem now exposes public-shape validity, core statement binding, full nullifier/commitment/ciphertext vector binding, input/output vector binding, value-balance binding, stablecoin payload binding, tx-leaf/action preconditions, and the complete tx-leaf equality facts before any deployed-verifier soundness assumption is used. `native_tx_leaf_full_statement_artifact_output_slot_full_binding` specializes that package to selected output rows, carrying output-slot facts, statement/proof-binding rows, wrapper/public/statement facts, native commitment/ciphertext/output-count gates, and native artifact digest/backend gates together. Downstream assumption-bound packages still compose canonical deployed-verifier facts, native/per-asset authorized-delta projections, total input-slot statement/proof-binding facts, active input no-theft facts, proof-keyed transfer payload full-binding facts, wrapper surface facts, root/fee/balance-slot/stablecoin identity bindings, spend/balance exposure, authorized asset delta, and receipt/public-input/proof/backend equality gates under the explicit deployed-verifier soundness assumption; accepted transfer payload admission now exposes binding-hash, proof-binding-hash, and fee facts so `proof_keyed_transfer_payload_active_input_no_theft_full_binding` carries both the action binding key and decoded proof binding key plus payload/native fee agreement, public-input binding, root/anchor binding, statement/proof nullifier-slot alignment, native proof/backend/ciphertext-payload equality gates, and field-level tx-leaf binding facts. `proof_keyed_transfer_payload_input_slot_authorization_full_binding` extends the same proof-keyed package to every indexed input slot, including inactive padding slots, so authorization-or-inactive-zero facts stay coupled to payload, statement/proof, root, and native tx-leaf gates. `Hegemon.Native.TransferNoTheftBoundary.validated_transfer_payload_active_input_no_theft_full_binding` and `validated_transfer_payload_input_slot_authorization_full_binding` compose accepted decoded transfer payload admission, singleton block-action validation acceptance, payload-before-order and order-before-state precedence, accepted tx-leaf/action binding, and the canonical statement surface into active no-theft and total input-slot authorization-or-inactive-zero facts before modeled transfer state mutation. `Hegemon.Transaction.ProofSystemBoundary.canonical_boundary_facts_output_slot_bound_to_statement`, `deployed_soundness_canonical_surface_input_slot_boundary_facts`, and `deployed_soundness_canonical_surface_output_slot_boundary_facts` expose output-slot and direct input/output statement/proof-binding packages from the same packaged canonical boundary, and `canonical_boundary_facts_authorized_asset_delta_value` exposes per-asset authorized-delta values directly from that packaged boundary. `Hegemon.Privacy.NativeObserverSurface` now carries active observer rows through direct public-shape, canonical-statement, and proof-binding commitment/ciphertext-hash vector indices, byte-bounded fixed chain ciphertext wire shape, and native ciphertext-hash, ciphertext-payload-hash, and output-count equality gates, so future ciphertext-hash-to-wire and wallet/refinement proofs can target concrete selected-row facts instead of only recursive slot evidence. This proof does not prove SCALE decoder correctness, ciphertext hash security or implementation equivalence, DA-root hash security or implementation equivalence, statement-commitment hash security or implementation equivalence, recursive proof cryptographic soundness, native tx-leaf proof soundness, ML-KEM/AEAD confidentiality, or complete native-node equivalence.

The transfer no-theft boundary also has `*_from_spend_soundness` variants for both active-input no-theft and total input-slot authorization. These variants prove the same validated transfer packages from `DeployedTxVerifierSpendSoundnessAssumption`, so no-theft publication can be reviewed without depending on the balance/public-field half of deployed verifier soundness.

The native tx-leaf artifact projection refinement now composes the bounded artifact parser with the canonical statement surface before raw-ingress publication proofs use it. `Hegemon.Native.TxLeafArtifactProjectionRefinement` proves parsed artifact shape facts for bounded serialized/public vectors, proof length, commitment rows, and backend default/validity; derives the parser-to-canonical projection package from generated active-count/vector-count evidence, canonical statement vector facts, and accepted native tx-leaf/action binding gates; packages parsed artifact facts with pending-action byte publication and raw-ingress pending-action tx-leaf publication; and now pairs that parsed/raw-ingress surface with canonical native artifact boundary facts plus full or spend-only deployed verifier boundary facts under explicit soundness assumptions. Production `superneo-hegemon` generated vectors and regressions check canonical statement vector projection, active input/output flag count agreement with compact nullifier/commitment/ciphertext-hash vectors, non-binary active flag rejection, active-flag/vector-count alias rejection, and stablecoin payload projection drift rejection. This tightens the implementation-equivalence target without adding runtime work, while still leaving full arbitrary-byte serialization-to-statement-vector refinement, deployed proof-system soundness, hash security, DA availability, and complete native-node equivalence as explicit open assumptions.

The raw-ingress no-theft publication layer now composes those native tx-leaf and transfer boundary facts with the raw-ingress pending-action publication surface. `Hegemon.Native.RawIngressTransferNoTheftPublication.accepted_raw_ingress_transfer_payload_no_theft_authorization_publication` keeps replayed supply, final nullifier uniqueness, tx-leaf statement/proof artifact facts, active-input no-theft facts, and total input-slot authorization-or-inactive-zero facts on the same raw replay witness used for pending-action bytes, sidecars, canonical publication, and tx-leaf artifact binding. `accepted_raw_ingress_transfer_payload_authorized_asset_delta_value` ties that raw path to the canonical authorized per-asset delta value, and `accepted_raw_ingress_transfer_payload_public_non_native_nonzero_requires_stablecoin_exception` proves non-native nonzero public deltas on that path require the public stablecoin exception. The raw publication path now also has a constructor from packaged canonical spend-boundary facts and a SmallWood/native-policy certificate theorem that consumes `SmallWoodPublicStatementVerifierExportFacts` plus accepted native stablecoin policy authorization to carry exact public-authorized delta equality, native policy-authorized stablecoin exception surface, and native live authorization facts. It intentionally keeps deployed verifier soundness as an explicit assumption rather than claiming AIR/STARK/SmallWood proof soundness.

`accepted_raw_ingress_transfer_payload_no_theft_authorization_publication_from_spend_soundness` proves the same raw-ingress publication record from the spend-only deployed verifier assumption for consumers that need no-theft/input-slot authorization but not asset-delta or balance/public-field conclusions.

The selected-output native observer privacy-game boundary now also packages fixed chain-wire and projected-DA facts for both worlds through `native_tx_leaf_ciphertext_privacy_game_selected_output_wire_da_commitment_boundary`, while keeping ML-KEM, AEAD, KDF, RNG, and raw-wire indistinguishability assumptions explicit. The single-world selected-output boundary additionally has `native_tx_leaf_active_output_ciphertext_boundary_binds_projected_da_hash`, which connects projected DA bytes to the public ciphertext-hash row through an explicit hash-match predicate. `native_tx_leaf_ciphertext_privacy_game_decrypts_selected_output_to_statement_commitment_and_projected_da_hash` composes that privacy-game projection with recipient decrypt-to-commitment, so the selected output reconstructs the statement/proof-bound commitment while both worlds' selected DA preimages satisfy the explicit hash predicate. These are selected-row targets for future ciphertext-hash-to-wire and wallet/refinement work, not proofs of ciphertext hash security, ML-KEM/AEAD security, or full native-node equivalence.

The native observer privacy-game boundary is now quantified over all active output slots for the public-summary, projected-DA, and successful-recipient-decrypt portions: `native_tx_leaf_ciphertext_privacy_game_all_active_outputs_select_same_public_boundary`, `native_tx_leaf_ciphertext_privacy_game_all_active_outputs_projected_da_boundary`, and `native_tx_leaf_ciphertext_privacy_game_all_active_outputs_decrypt_to_statement_commitment_and_projected_da_hash` lift the selected-row packages to every active output in the accepted native tx-leaf surface. The all-active secret-resampling boundary now also proves selected/all-active native public metadata output-row packages survive independent left/right private-witness and prover-randomness resampling while carrying the explicit proof-system, wallet metadata, timing/batching, and network metadata assumptions. `native_tx_leaf_ciphertext_privacy_game_all_active_outputs_open_assumption_decrypt_da_boundary` packages the all-active decrypt-to-commitment/projected-DA hash theorem with the open privacy assumption object, so deterministic observer leakage, secret-resampling stability, same-wire discharge, and the explicit proof-system/wallet/timing/network assumptions travel with every active-output implementation evidence package. This still leaves the ML-KEM/AEAD/KDF/RNG, simulator-ZK, wallet metadata, timing, network metadata, and BLAKE3/hash assumptions explicit.

The selected-output public-metadata theorem, `native_tx_leaf_active_output_public_metadata_boundary`, is the narrower deterministic layer underneath that privacy-game package. It proves the active tx-leaf/action output row is bound to canonical statement/proof output slots and that valid observer-chain surfaces agree on public metadata leakage and ciphertext counts without requiring raw ciphertext equality. It is an implementation-equivalence/privacy-boundary theorem, not a replacement for cryptographic indistinguishability.

Consensus recursive-block admission is now represented separately in Lean: generated vectors check recursive_block_v1/v2 artifact envelope kind, verifier profile, artifact byte cap before decode, decode, header version, tx-count, statement commitment, public replay, and the hardened direct `RecursiveBlockVerifier` rule that rejects generic registry verification without verified-record semantic replay inputs. This proof does not prove native tx-leaf proof soundness, recursive proof cryptographic soundness, public replay semantic correctness beyond the separate recursive-public-replay field-propagation claim, BLAKE3 security or implementation equivalence, or complete block proof validity.

Consensus DA-root byte binding is now represented separately in Lean: generated vectors check ciphertext blob length-prefixing, DA-param rejection, shard-count arithmetic, `da-leaf`/`da-node` preimage bytes, child-order binding, and Merkle proof-step orientation against production `consensus::build_da_blob` and `state-da` helpers. A focused independent `state-da` oracle also rebuilds chunk/page Merkle levels, duplicate-last odd padding, proof paths, and proof replay while rejecting orientation/index/root mutations. This proof does not prove Reed-Solomon correctness, BLAKE3 security or implementation equivalence, sampling probability, chunk network availability, ciphertext sidecar availability, recursive proof cryptographic soundness, or complete native-node equivalence.

Consensus native tx-leaf admission is represented separately in Lean: generated vectors check missing proof envelopes, tx_leaf envelope kind, native verifier-profile agreement, artifact size caps, receipt verifier-profile agreement, expected artifact-hash checks, and the invariant that every structurally accepted artifact returns `needs_backend_verification` against production `evaluate_native_tx_leaf_admission`. No cache field or cache-hit outcome exists in the acceptance relation. Production always reruns the exact backend before inserting a result into the diagnostic post-verification cache; the cache is never validity authority. This proof does not prove native tx-leaf artifact parsing, statement-hash preimage binding, native backend proof soundness, artifact-hash security or implementation equivalence, or complete block proof validity.

Consensus receipt-root admission is now represented separately in Lean: generated vectors check receipt-root payload leaf/receipt count agreement, tx-validity claim agreement, transaction artifact availability, receipt_root envelope kind, native verifier-profile agreement, artifact size caps, tx-artifact count agreement, statement-commitment agreement, and verified leaf-count agreement against the production helpers used by `ParallelProofVerifier` and `ReceiptRootVerifier`. TxValidityClaim exact matching is a sibling Lean/vector gate: provided claims must match verified backend artifact receipts and statement bindings field-for-field before aggregation or recursive block paths trust them. This proof does not prove native tx-leaf proof soundness, native receipt-root byte parsing, native receipt-root cryptographic fold soundness, backend transcript challenge derivation, BLAKE3 security or implementation equivalence, or complete block proof validity.

Consensus recursive-block admission is now represented separately in Lean: generated vectors check recursive_block_v1/v2 envelope kind, verifier-profile agreement, artifact byte caps before decode, artifact decode success, header-version agreement, tx-count agreement, statement-commitment agreement, and public replay agreement against the production helper used by `ParallelProofVerifier` and `RecursiveBlockVerifier`. This proof does not itself prove native tx-leaf proof soundness, recursive proof cryptographic soundness, recursive semantic-input source binding, BLAKE3 security or implementation equivalence, or complete block proof validity; recursive semantic-input source binding is covered by the separate consensus recursive semantic-input claim.

Consensus recursive public replay is now represented separately in Lean: generated vectors check recursive_block_v1/v2 tx-index ordering, semantic-field propagation, v1 message-root carriage, v2 message-root omission, and public tuple byte lengths against production `block-recursion` public replay helpers. This proof does not prove BLAKE3/fold_digest48 security or implementation equivalence, recursive proof cryptographic soundness, native tx-leaf proof soundness, semantic-input source binding except through the separate consensus recursive semantic-input claim, or complete block proof validity.

Consensus recursive semantic inputs are now represented separately in Lean: generated vectors check nonempty/nullifier/DA admission, rejection precedence, and source binding for expected statement commitment, parent/applied commitment-tree roots, kernel roots, nullifier root, DA root, header message root, and recursive tree-state commitments against the production consensus semantic derivation used before recursive block verification. This proof does not prove BLAKE3, DA erasure-code, Merkle tree hash, kernel-root hash, nullifier-root hash, or recursive-state-commitment cryptographic security or implementation equivalence, native tx-leaf proof soundness, recursive proof cryptographic soundness, consensus block-header validity, or complete block proof validity.

Consensus statement-anchor admission is now represented separately in Lean: generated vectors check statement-binding count agreement, latest parent-root acceptance, retained parent-root-history acceptance, binding-count mismatch rejection, unknown-root rejection, and rejection of anchors created only by earlier same-block commitment appends against the production `validate_statement_anchor_history` helper called before recursive semantic derivation, artifact verification, or final tree transition. This proof does not prove commitment-tree hash security or implementation equivalence, root-history durability, transaction proof soundness, native tx-leaf proof soundness, nullifier uniqueness, note commitment correctness, or complete block proof validity.

Consensus block tree-transition control flow is now represented separately in Lean: generated vectors check starting-root agreement, nonzero commitment application including zero filtering, tree-full application failure, ending-root agreement, accepted applied-root return, and rejection precedence against the production `verify_and_apply_tree_transition_without_anchors` helper used after block proof verification. The commitment-tree membership handoff is separately represented: Lean packages consensus/state/provided-root agreement, root-history membership, state path export, and transaction Merkle-path acceptance, while formal-core checks production `CommitmentTreeState`, `state_merkle::CommitmentTree`, and transaction `MerklePath::verify_with_depth_and_node` agree under the real `merkle_node` combiner. The `state-merkle` crate now also has an independent append/path/root-history oracle for production append roots, authentication paths, stale-root rejection, full-tree rejection, path bounds, and atomic oversized batch-extension rejection. These proofs do not prove commitment-tree hash security, exhaustive tree implementation equivalence for all depths/sequences, note commitment correctness, native tx-leaf proof soundness, recursive proof cryptographic soundness, DA soundness, or complete block proof validity.

Consensus proven-batch binding is now represented separately in Lean: `Hegemon.Consensus.ProvenBatchBinding.accepts_iff_binding_preconditions` proves the complete executable acceptance predicate for route compatibility, tx-count binding, statement-commitment binding, DA-root binding, nonzero DA chunks, equality to the recomputed DA encoding chunk count, block-artifact envelope kind/profile agreement, and recursive-block receipt-root exclusion, while generated vectors check that Rust `evaluate_proven_batch_binding` matches the Lean table. Production derives both the DA root and expected chunk count from the same recomputed DA encoding before recursive or receipt-root proof verification. This proof does not prove DA erasure-code soundness, BLAKE3 security, recursive proof cryptographic soundness, native backend soundness, or complete native-node equivalence.

The generic consensus compatibility `PowConsensus` miner-identity rule is also represented in Lean: generated vectors check rejection of BFT signature bitmaps, unregistered miner commitments, non-ML-DSA-65 signature lengths, invalid signature bytes, and failed verifier results before accepting its registered-miner path. This is compatibility and formal evidence for identity-bearing consensus profiles, not an active native V2 admission requirement. ML-DSA unforgeability, implementation equivalence, miner key custody, and key-registration governance remain separate assumptions. Header signing preimage byte grammar for that compatibility surface is covered by the consensus header-preimage Lean kernel.

Consensus version admission is represented in Lean as well: generated vectors check initial bindings, activation and retirement height boundaries, same-height retirement precedence, duplicate initial binding deduplication, and first unsupported transaction ordering against `VersionSchedule::validate_versions`, the helper called by PoW and BFT block import. Social upgrade governance, manifest correctness, and per-version proof-system soundness remain separate assumptions.

The bridge message-root transcript grammar is represented in Lean as part of the bridge formal slice: generated vectors check the exact root preimage domain, count bytes, per-hash length prefixes, ordered hash sequence, and invalid hash-length rejection against the production `protocol-kernel` root preimage helper. BLAKE3 cryptographic security and implementation equivalence for the final 48-byte root remain separate assumptions checked only by independent reference vectors and external cryptographic review.

The bridge long-range proof-shape admission table is represented in Lean as well: generated vectors check verifier-hash binding, message-count binding, header/MMR length shape, checked trusted-checkpoint sample-start arithmetic, trusted/message/tip height ordering, selected message source, sample-domain size, duplicate sample-index rejection, FlyClient sample height/opening-index agreement, confirmation policy, tip-work policy, and claimed-output agreement against the production `consensus-light-client` helper called by the long-range verifier. Bridge checkpoint-output byte grammar is separately represented in Lean: generated vectors check the exact output domain, fixed 436-byte journal tuple, 471-byte canonical preimage, trusted-checkpoint digest binding, field order, scalar endian encodings, decode round-trip, and fixed-length rejection against the production output helpers. Header-MMR opening shape is separately represented in Lean: generated vectors check peak decomposition, leaf bounds, sibling-count requirements, local-index derivation, and left/right path orientation against the production helper used by standalone and long-range MMR opening verification. Header-MMR parent/root transcript byte grammar is separately represented in Lean: generated vectors check the exact parent/root domains, u32/u64 little-endian counters, left/right child order, ordered peak concatenation, empty roots, and reversed-peak distinction against the production preimage helpers. FlyClient sample transcript/index derivation is separately represented in Lean: generated vectors check the exact domain-separated preimage bytes, u64/u32 little-endian bounds and counters, digest-prefix modulo reduction, raw duplicate sample preservation, sample-count truncation, and empty/reversed ranges against the production sampler helpers. SHA-256 implementation equivalence, BLAKE3 transcript-hash security/equivalence, PoW hash security, MMR hash binding, probabilistic FlyClient sampling soundness, and complete bridge light-client soundness remain separate assumptions.

### 2.6 Independent transaction proof mode

#### Bounded-policy candidate delta (October 16, 2026)

The new candidate implements exactly two fixed OR branch slots, each requiring
one spending credential AND an absolute minimum reference-parent height AND
an optional SHA256 preimage. A branch may commit to mandatory public preimage
release; release requires a hash condition. A satisfied branch controls the
ordinary payment destinations and fee, rather than supplying an independent
joint signature. There is no arbitrary nesting, threshold or relative-delay
language. The owner commits chain, asset, version, both branches and a shared
nullifier key; every branch spends the same note with the same nullifier.

The current compact relation is `Hegemon.PrivateSpend.BoundedPolicy.CompFF01.Packed.v4`, with 86
public words and `HGPSLC02`/circuit 12 transport: a 568-byte preamble and two
2,608-byte ciphertexts, followed by the actual proof. HTLC disclosure is opt-in
at lock creation under a fresh releasing owner domain. Old private HTLC owners
and exact `PSN2` plaintexts stay unchanged; bounded policies and releasing HTLCs
use `PSN3`. A minimum parent height T first permits inclusion at T+1.
Releasing action export/broadcast irreversibly exposes its preimage even if
orphaned; release alone does not prove cross-chain swap safety. No HTLC claim
upper deadline is added, so the existing claim/refund race after timeout remains.

Source capability and registry checks require the exact qualified tuple.
Historical 77-word and v3/q58 descriptions, measured predecessor proof bytes
and retained PR205/G1–G8 receipts keep their original identities. The compact
v4 proof measurements above do not replace its changed mathematical/source
obligations or the fresh wallet/node lifecycle and final artifact checks. See
[bounded policies](docs/BOUNDED_POLICIES.md) for limits, private handoffs,
CLI workflow and the validation boundary.

The prepared source-authorized PrivateSpend wallet route uses the same common
relation and proof geometry. A wallet derives its authority from the exact
source-owned mainnet capability and validated manifest/genesis; the existing
authorized prover and journal retain and submit the unchanged proof. A bounded
unsafe loopback pending-action observer returns only already-public canonical
action bytes. These finite wallet/RPC changes require their own actual scoped
compiler/regression review and exact postimage pins. Empty source registries
still reject. The local release runner copies an existing private custody
fixture into fresh stores using produced binaries. A legacy 2-of-3 fixture
exercises six proof cases; a single-key fixture exercises four fresh cases
(ordinary, lock, claim and refund), with its treasury payout using the ordinary
case. The historical35-check/six-case receipt is not a fresh single-key receipt.
Report the actual custody/coverage and required release checks before packaging;
a local lifecycle does not itself close G8 or establish operator deployment.
No new key, recipient or mainnet identity is inferred.

The current pool interface separates work/share submission, public reward
accounting and wallet spending. `--rpc-methods=pool` is a loopback-only method
allowlist used behind an authenticated tunnel. `hegemon_blockReward` returns
canonical observations and exact decimal atom strings; its public recipient
binding is not the whole shielded address. Both miner and treasury rewards
created at height `h` enter the spendable note tree at the end of `h + 119`
(miner before treasury, after ordinary outputs), so their first spending block
is `h + 120`. Ordinary outputs retain their prior timing. The maturity rule and
pending-state codec require the corresponding fresh launch identity/state;
old roots and proof artifacts cannot be reinterpreted under it. See
[external mining pool interfaces](docs/POOL_INTERFACES.md) for the contract,
reorg/accounting boundary and separate single-key operator-tool scope.

Solo miners can provision a height-indexed file of public payout addresses.
The full wallet derives independent spending, viewing, encryption and diversifier
keys from its existing secret material, the chain ID and the candidate block
height. Each child uses address index zero. Mining nodes select the address
while building a template. The wallet rediscovers it from the public reward
opening at its original height and uses the same child for its nullifier and
spend. The schedule is operator-private association data. Blocks use the
existing reward format, maturity queue and spending proof.

The width-16 candidate compressor uses the separate `COMPFF01` compression
identity and returns `P(left || right || domain || COMPFF01)[i] + left[i]`
in the Goldilocks field for all seven output limbs. Permutation rounds,
matrices and constants remain unchanged. The variable-length sponge retains
its original suite and `SPONGEV1` framing. Native/ring calls, manually emitted
V8/RP06 constraints, chained output references and witness material apply the
same feed-forward equation while permutation trace cells remain raw.

Compression-bound owners, default Merkle roots, proof source/transcript
identities and encoded V8/RP06 programs require regeneration. Saved root and
frontier codecs require the new compression marker. Ordinary `PSN1` payloads
retain their encoding; conditional notes require mode-bound `PSN2`. Old roots,
conditional payloads and proof identities are rejected rather than rewritten.
Six regenerated current-mode private-spend proofs verify unchanged under
relation `3ef6aaa1…182756a`: each inner proof is 1,926,125 bytes and each complete
carrier is 1,931,869 bytes, an actual 456-byte increase. All six share the same
static source geometry and opaque ciphertext shape. Unmodified predecessor
proofs and carriers reject under the repaired context. This finite evidence
does not establish a new hash-security proof, complete privacy or universal
source refinement. Full lifecycle qualification and production authorization
remain separate requirements.

The active product path is an ordered chain of independent native SmallWood transaction proofs. Every shielded transfer carries one canonical `tx_leaf` artifact. Block authors preflight those proofs and publish no `proven_batch`, `block_artifact`, receipt root, commitment proof, or recursive candidate. Import verifies each transaction proof, its parent-state anchor, the ordered DA projection, and the resulting state transition through `InlineRequired`. Historical `recursive_block_v1` and `recursive_block_v2` artifacts remain readable only for replaying blocks that already contain them; the native `receipt_root` object is decode-only.

Wallet synchronization mirrors a local full node or a trusted operator's full
node, which is trusted for consensus, chain selection, transaction-proof
verification and state validity. Wallet body/hash/root and reorg-journal checks
establish consistency with that RPC's data, not independent chain validity or
generic untrusted-RPC/light-client security. The high-level V8 builder proves
and verifies locally; its low-level RPC helpers check transport framing,
context and byte bounds and preserve the proof. The node independently verifies
that proof before admission. Future untrusted-RPC support requires authenticated
headers and chain selection plus all relevant proof, consensus and
state-transition checks; a STARK verifier call alone is insufficient. These
wallet boundaries do not change source capability or production authority.

The SMZ9 prover's commitment implementation uses bounded subcoset FFT blocks
and coefficient-based openings to avoid retaining the full evaluation matrix.
This changes local computation and parallel hashing order, not the intended
indexed leaf values, verifier relation or self-contained proof grammar. The
differential tests and measured development runs are described in METHODS;
they do not establish universal implementation or oracle-trace refinement,
and do not authorize this proof family for production.

Prover-only DECS randomness tapes use one checked contiguous allocation, indexed
by canonical leaf position. Entropy is still requested and accounted for in the
same fixed-size batches; opened tapes retain the existing proof serialization.
Wallet submission and canonical sync share one source-capability profile/domain
selector, so SMZ9 and SMZA framing, size limits, and activation checks cannot
silently diverge. Explicit retained-test contexts are absent from ordinary
builds and do not install production authority.

V8 replay may verify up to four independent exact leaves ahead of ordered
state application. The source-owned connector uses a shared FIFO pool of at
most four workers for both window and direct calls; nested calls already on
that pool execute directly to avoid deadlock. Cheap contextual decoding and
existing action/byte limits precede dispatch. Results are consumed in canonical
order with the existing root, nullifier and lifetime checks; worker completion
order cannot authorize state writes or change the first reported failure.
Stateful test verifiers keep the sequential default. Single-CPU hosts or pool
initialization failure retain the legacy per-caller sequential fallback, not a
claimed global worker bound. Proof bytes and verifier equations are unchanged.

The v0.11.8 pre-mainnet launch verifier uses the same pool for windows of
two to four private spends against one immutable set of canonical parent
references. It joins the window before applying any result. Single leaves,
mixed groups, assets and nested calls retain sequential verification. Only
the digest of embedded HTLC relation sources is initialized once per process.
Network identity, proof authority, reference checks and lifetimes are still
evaluated for the selected chain and height.

Native CPU mining records completed SHA-256d nonce trials once per batch.
Workers share one elapsed clock while at least one worker is active. The
current session keeps 60 one-second buckets. Stopping or replacing workers
ends the session and advances a generation number. A late batch can still
increase the process total, but it cannot enter a replacement session.
Reading the mining RPC never starts a measurement or clears a bucket.

RP05 CI now separates a source-only guard, bounded incremental theorem
compilation/body audits, and scheduled/manual cold project replay. Supplemental
roots preserve the four reviewed endpoint statements. The
[primitive audit](docs/crypto/RP05_PRIMITIVE_ASSUMPTIONS.md) pins the six concrete
games; all numerical advantages remain unquantified. The
[adaptive context obligation](docs/crypto/RP05_ADAPTIVE_CONTEXT_OBLIGATION.md)
records a checked adaptive parsed-context model bound below `2^-130`, with
the parsing connection and efficient-extractor requirement still open. These changes grant no production authority.

The RP05 mathematical interface is maintained in `formal/rp05`: four public
entry modules expose soundness, adaptive privacy, authorization/nullifiers and
history conservation without changing their explicit hypotheses. Its generated
source tree is the pinned transitive import closure, not a second protocol
implementation. Shared generic representation transports live under
`formal/rp05/shared`. The canonical release-evidence manifest is
`docs/crypto/rp05_release_manifest.json`; the checklist and live proof map consume
the same evaluated source/object/receipt freshness. Component-node counts do not
establish endpoint completion or production authority.

The public privacy interface now distinguishes adaptive two-witness
indistinguishability from real-versus-public-simulator zero knowledge. The
simulator's compiled program is independent of witness representatives of
the same public strategy. The current authorization interface separately
exposes active-input five-word credential/seven-word owner binding and the
positive-native-spend chronological note/unspent join; it does not silently
promote pairwise nullifier consistency to unrestricted ownership. See
`docs/crypto/RP05_INDEPENDENT_REVIEW_RESOLUTIONS.md` for the exact endpoints,
known-empty-note scope, and residual implementation/primitive trust, including
the framed six-limb BLAKE2b ciphertext commitment.

* Block authors include only the ordered shielded transfer actions and the miner-local coinbase action. Candidate-artifact actions are retired from new block construction.
* A chain-level `ProofAvailabilityPolicy` still has the wire values `InlineRequired` and `SelfContained` for compatibility. New blocks use `InlineRequired`; `SelfContainedAggregation` is entered only when replaying a historical block that already carries one recursive artifact.
* The shipped unsigned transfer format remains native `tx_leaf`; there is no product fallback to legacy inline STARK transfer verification.
* Non-empty shielded blocks fail closed unless every ordered native `tx_leaf` verifies and binds to the canonical statement, parent state, DA projection, and resulting state transition. New blocks fail closed if `proven_batch` or `block_artifact` is present.
* Authoring directly preflights the ordered transaction proofs through the consensus verifier before constructing mining work. Proof verification runs from a canonical snapshot without holding the node state lock; the template is used only if the tip and selected action bytes still match after verification. It does not build or wait for an aggregate.
* Local RPC and network-originated shielded transfers both complete full native `tx_leaf` verification before sled or in-memory publication. Semantic-hash single-flight and a bounded negative cache suppress repeated immutable failures even when arrival timestamps change. Separate one-lane peer, local, and template limits share a three-lane verifier cap, so an untrusted peer cannot consume local or mining capacity. A batch failure isolates proofs in parallel, durably quarantines only deterministic failures, and retries valid siblings once; startup applies the same sanitizer to persisted rows. Candidate artifacts and externally submitted coinbases are rejected before mempool budgeting; coinbase actions are authored only by the mining path.
* Native sync, metadata, action-request projection, and action decoding are exact-admission gates: bounded sync messages reject legacy bincode and trailing bytes, SCALE and bincode helpers reject unconsumed bytes plus parser-accepted bytes that do not round-trip to the canonical encoding, native metadata load accepts only exact current identity-free `NativeBlockMeta`; retired identity-bearing V2, signed V1, and unsigned V1 encodings are identified and rejected, as are trailing or noncanonical encodings, `hegemon_submitAction` accepts only strict known JSON fields with empty wallet-compatible kernel-envelope fields, and block action payload counts must match the header before semantic validation. The Lean codec-admission package also proves the inverse non-malleability direction: accepted sync, exact-decode, current-only metadata, and block-action codec surfaces imply parser acceptance, full byte consumption, canonical exact re-encoding where applicable, current-format acceptance with legacy rejection, and action-count agreement. Non-empty unimplemented envelope fields such as object refs, authorization proofs/signatures, or aux data reject before `PendingAction` staging instead of being silently projected away. Action-request projection vectors now instantiate every supported submitAction route family before route-specific semantic validation: outbound bridge, inbound bridge, bridge verifier registration, inline transfer, sidecar transfer, sidecar transfer with empty staged proof bytes, candidate artifact, and coinbase. Candidate-artifact pending actions additionally require the live route payload bytes to exact-decode as `SubmitCandidateArtifactArgs` and match the duplicated `candidate_artifact`; malformed route bytes, artifact mismatch, and custom proof-kind routes are named Lean rejection surfaces with native regressions where production can instantiate the concrete enum. Coinbase pending actions now have raw `MintCoinbaseArgs` SCALE wire vectors checked through production exact decode. After exact decode, block actions must also satisfy embedded `tx_hash` recomputation and uniqueness before import or decode-only consumers observe them. Persisted pending-action reload is represented by a separate Lean-conformance-checked admission table: malformed sled keys, sled-key/embedded-`tx_hash` mismatch, recomputed `pending_action_hash` mismatch, and duplicate loaded hashes reject before locally reloaded actions can enter mining selection. These codec, action-request projection, action-hash, and pending-action reload boundaries are represented in Lean and checked against the production native helpers.
* The native block `action_root` transcript is Lean-conformance-checked before hashing: the root preimage is the fixed `hegemon-native-extrinsics-v1` domain, little-endian action count, and ordered 32-byte action hashes. BLAKE3 security/equivalence remains a separate assumption.
* Native action state effects are planned before pending root preview, memory replay, sled-backed import, or canonical index rebuild mutates state. The Lean-conformance-checked planner rejects checked u64 commitment leaf-count overflow, zero or duplicate nullifiers, and already-consumed inbound bridge replay keys before commitment roots or bridge message roots are derived; import and rebuild additionally check canonical ciphertext/commitment count agreement before commitment, nullifier, replay, action, or ciphertext-index writes occur. Reorganization and startup canonical-index repair first compute a complete canonical index rebuild plan and only then install replacement canonical height, commitment, nullifier, replay, or ciphertext indexes through atomic sled transactions, and startup repair first replays the canonical chain and compares replayed best metadata, commitment tree, nullifier set, and bridge replay set against loaded state, so semantic rebuild failures such as missing sidecar ciphertexts leave the previous canonical indexes intact. Startup reload of canonical block indexes is represented by a separate Lean-conformance-checked admission table: the stored best header must be present by hash, the best-to-genesis chain must reconstruct from the computed native genesis, canonical block metadata must match the chain, every height index must be well formed and exact, and a missing legacy genesis marker may be repaired only after those checks accept. Startup reload of canonical commitment/nullifier state is also represented by a Lean-conformance-checked admission table: nullifier keys and markers must be exact, commitment keys/values must be exact and contiguous from zero, the commitment tree must rebuild, and loaded commitment/nullifier roots must match the committed best header roots. Startup reload of consumed inbound bridge replay state is also represented by a Lean-conformance-checked admission table: replay keys/markers must be exact, replay-derived canonical block history must have no duplicate inbound replay keys, and the loaded consumed set must exactly match that canonical history. These proofs do not prove sled transaction implementation correctness, filesystem durability, BLAKE3 replay-key derivation, SCALE action decoding correctness, bridge receipt soundness, or complete native-node equivalence.
* The prospective Fresh-V3 storage design separates exact membership from the ordered header commitment. The active raw-48 `NullifierAccumulator` is an append-order MMR with a checked `u64` leaf count, at most 64 peaks, and RFC7693 BLAKE2b-384 over the centralized length frame plus distinct leaf/node/root/state V2 domains; `nullifier_root` commits to the exact count and ordered peaks, so action order is consensus-visible. The test-only V3 storage prototype models disk-authoritative exact duplicate and consumed-bridge replay admission in `canonical_membership`: generation-prefixed paired forward/reverse bases provide exact point lookup and ordinal replay, a bounded exact cache plus bounded `PersistentKeySet48` suffix overlay keeps snapshots independent of history, and the seven fixed membership trees include deterministic by-key/by-index/order WAL indexes. Prototype reorg work stages an invisible generation, streams an exact central-domain BLAKE2b-384 seal digest, atomically flips one authoritative active pointer with the trusted snapshot, then finalizes paired base rows in bounded transactions while the WAL remains authoritative. Cleanup checks that pointer and the target sealed row in the same deletion transaction. The compact snapshot is fixed-allocation SCALE (100 bytes inactive, 156 active) and binds an even epoch, base/active generations, raw `BlockId48` tip bytes, family counts, and active-WAL digest. Full startup validation streams the paired bases and active WAL with O(1) auxiliary memory; fast open may trust the compact marker only under the explicit host-and-disk-integrity TCB because the WAL digest does not authenticate compacted base rows. The executable Lean accumulator module proves the symbolic peak/carry/order schedule and drives schema-2 vectors into a Rust differential consumer; BLAKE2b security, sled correctness/durability, and compiled implementation equivalence remain explicit external assumptions. `canonical_membership`, `block_store_v3`, `fork_retention` and `reorg_wal` compile only under `cfg(test)` and have no production runtime callers. Active raw-48/V2 accumulation, the V8 typed store and `node_impl`/`storage` reorg paths remain the runtime implementation. Replacing the outer `NativeState` fields and wiring startup/mined/reorg publication plus final V3 rules/genesis pins remain release blockers.
* Native sync semantic admission is Lean-conformance-checked after decoded sync message admission: served response ranges are capped to local best and `MAX_NATIVE_SYNC_RESPONSE_BLOCKS`, missing-block request windows are capped to the same response size, zero caps fail closed, inbound responses with too many blocks are rejected through the generic bounded-request item-count helper before sorting or import, and served non-genesis canonical rows must pass metadata projection plus action-body decode/action-root verification before response publication.
* Network queue resource admission is Lean-conformance-checked against the existing queue accounting helpers: peer-send and event-channel queue reserves reject messages over cap, usize queued-byte overflow, and aggregate byte overrun in deterministic order; accepted sends increment queued bytes; full or closed channel outcomes roll the counter back; and reserve rejection takes precedence over channel state. Active P2P connections now begin under the smaller handshake frame cap before secure-wire promotion, inbound and outbound handshakes are timeout/backlog bounded, address exchange only retains capped dialable addresses, and peer send/broadcast/ping loops use nonblocking sends so full queues cannot stall network progress. This is a conformance and runtime DoS-hardening gate for resource paths, not a proof of tokio scheduler fairness or network liveness.
* The native admission cap for shielded transfer payloads is pegged to the exact live `tx_leaf` artifact envelope, while the inner embedded STARK proof remains separately capped at `512KiB`. Inline transfer ciphertexts now also pass a Lean/vector-bound resource projection before per-ciphertext hashing/materialization: route payload bytes, proof-plus-ciphertext decoded bytes, ciphertext count, max ciphertext bytes, aggregate ciphertext bytes, and work units are checked through the reusable bounded-request table at submit-action construction and transfer payload validation.
* Native shielded-transfer state admission is Lean-conformance-checked after decoded payload validation: anchors must be known, nullifiers must not be zero/spent/duplicate/pending under the relevant mempool or block state, output commitments must be nonzero, and enabled stablecoin payloads must have the exact binding present in native authorization state. The compatibility sidecar table additionally requires staged ciphertext sizes to match action metadata, but active native V2 rejects the sidecar route before that table can authorize mempool or block use. The nullifier state summary is now also derived from concrete spent/pending/action nullifier rows in Lean-generated vectors for mempool staging and block import, so same-action, prior-pending, and prior-spent duplicate precedence is checked against the production helpers.
* Native block-template action selection is Lean-conformance-checked before mining work is built: all candidate artifacts and all sidecar transfers are inactive under V2; only self-contained inline transfers can reach the template. The staged-sidecar eligibility table remains compatibility/research evidence and cannot override the V2 route gate.
* Proof sidecars (`da_submitProofs`) remain optional off-chain proposer coordination only. They are not part of consensus validity on the product path. The DA staging RPC (`da_submitCiphertexts`, `da_submitProofs`) is unsafe-only and must stay on a trusted local/proposer control plane behind `--rpc-methods=unsafe`; it is not a public submission surface. Topology/debug RPCs (`system_peers`, `hegemon_peerList`, `hegemon_peerGraph`) follow the same unsafe-only operator-plane rule, and safe `hegemon_nodeConfig` redacts local paths, listen addresses, bootstrap nodes, PQ verbosity, and peer limits. Persisted staged ciphertexts are proposer-local cache entries, not consensus state: restart reload derives availability only from hash-bound raw ciphertext bytes and drops malformed, oversized, hash-mismatched, or over-capacity cache entries through a Lean-conformance-checked admission table, so wallets/provers must still be ready to restage. Persisted staged proofs are also proposer-local cache entries: restart reload restores only well-formed 64-byte binding-hash keys with nonempty, in-budget proof bytes and drops malformed, empty, oversized, over-count, or over-byte cache entries through a separate Lean-conformance-checked admission table. When a sidecar transfer embeds a staged proof into the pending action path, native submission rechecks that the staged bytes still match the validated proof bytes and removes the consumed proof sidecar in the same sled transaction that inserts the pending action. Native RPC admission is represented in Lean: generated vectors check safe/pool/unsafe/public-submit and auto/default method policy, registered/capability-aware method gating and listing, timestamp ranges, byte parser caps, the 8 MiB normal HTTP body cap, existing 8-request listener cap, separate bounded public workers, and JSON-RPC batch caps against the production native RPC helpers and handler. Native pending-action and staged-proof byte budgets are represented in Lean: generated vectors check exact-limit acceptance, over-limit rejection, replacement of an existing staged proof, and saturating arithmetic edge cases against the production resource-budget helpers. Native sidecar upload admission is represented separately in Lean: generated vectors check ciphertext/proof request-count caps, strict DA upload request shape for representative raw JSON bytes, staged sidecar capacity with replacement semantics, proof binding-hash metadata, empty proof rejection, exact proof-cap acceptance, and oversized decoded proof rejection against the production DA staging helpers. The live staging RPCs preflight every item in a ciphertext/proof upload batch and persist accepted rows with one sled transaction before publishing the staged map after the durability barrier, so mixed valid/invalid batches cannot leave hidden storage rows. The pre-heavy-work resource-bound surface now composes accepted resource-budget, RPC admission, sidecar upload, mineable-action admission, action-request projection, transfer-payload admission, candidate-artifact admission, tx-leaf artifact parser/resource facts, and receipt-root schedule/resource facts into one Lean package, so pending-action/staged-proof byte caps, RPC row/batch/byte caps, strict submit-action JSON/kernel-envelope/route/nullifier/public-args/exact-payload predicates, strict DA upload request-shape predicates, sidecar proof preconditions, mineable-action preconditions, transfer proof/ciphertext caps, recursive artifact proof caps, tx-leaf byte-shape plus raw/decoded/item/proof/aggregate/work request bounds, and receipt-root nonzero-leaf, exact leaf/fold schedule, raw/decoded/item/max-item/aggregate/work request bounds are reviewed together before expensive proof, recursive verification, receipt-root folding, or block-template work. Candidate-artifact validation now also projects declared bytes, proof bytes, receipt bytes, recursive proof bytes, tx count, and DA chunks into the reusable bounded-request caps before accepting an artifact. The generic bounded-request table separately proves raw-byte, decoded-byte, item-count, per-item, aggregate-byte, and work-unit caps with deterministic rejection precedence; formal-core checks generated bounded-request vectors against production `evaluate_native_bounded_request_admission`, and native block-action decode, native sync response-count admission, tx-leaf artifact resource projection, receipt-root artifact resource projection, and candidate-artifact resource projection are concrete low-cost consumers of the table. Parser correctness, remaining per-family production bindings, and benchmark caps remain explicit theorem assumptions. Native staged-ciphertext reload is represented separately in Lean: generated vectors check key-shape, ciphertext byte-cap, ciphertext-hash equality, capacity, and drop precedence against the startup reload helper. Native staged-proof reload is represented separately in Lean: generated vectors check proof key-shape, nonempty proof bytes, proof byte-cap, staged proof count capacity, aggregate proof byte capacity, and drop precedence against the startup reload helper.

The native node enforces the same proof contract at import. `node/src/native` rebuilds the consensus transaction stream from the ordered shielded actions, applies the next-height manifest policy before artifact decoding, verifies every authorized native `tx_leaf` artifact through `consensus::proof::ParallelProofVerifier`, checks the resulting DA and state transition, and rejects placeholder or malformed proof bytes before mutating sled state. The production manifest authorizes no historical recursive artifact; the retained compatibility verifier is reachable only under an explicit bounded manifest range. Native PoW fork choice is cumulative-work based: side branches are persisted by hash, and when a higher-work branch wins the node replays that branch from genesis to rebuild canonical height, commitment, nullifier, ciphertext, and mempool indexes. On startup, the node validates persisted canonical block indexes through a Lean-conformance-checked admission helper before trusting them: the `best` record must match the hash-addressed block record, the reconstructed canonical chain must start from the computed genesis, canonical heights/chain id/rules hash/work hash and height indexes must match exactly, malformed or extra height keys reject, and missing legacy genesis markers are repaired only after the chain/index binding succeeds. It then validates persisted canonical commitment/nullifier state through a separate Lean-conformance-checked helper before trusting it: malformed nullifier keys or markers reject, commitment keys/values and indexes must be exact, and loaded roots must match the persisted best header. Reorganization and startup canonical-index repair compute the full canonical index rebuild plan before installing replacement canonical sled indexes, and startup repair first replays the canonical chain and compares replayed best metadata, commitment tree, nullifier set, and bridge replay set against loaded state, so semantic rebuild failures do not erase the prior canonical height, commitment, nullifier, bridge-replay, or ciphertext indexes. Canonical reorg pending resurrection now rebuilds the pending set by semantically re-admitting existing pending actions first and then orphaned old-chain actions against the rebuilt canonical state, so duplicate orphaned nullifiers, unauthorized proof bindings, and resource-budget overflows are quarantined before the pending-action tree is persisted or the reorganized state is published. Successful canonical reorgs require every winning-suffix block record to be exact and durable before the canonical transaction. `CanonicalSuffixReorgCommit` then declares `block_record_writes = 0` and replaces only the height/canonical-state/pending indexes and best pointer before publishing the reorganized in-memory state; it never rewrites the pre-stored block records. Startup canonical-index repair removes stale canonical commitment/nullifier/bridge replay/ciphertext index/archive rows and installs the rebuilt rows in one sled transaction before open returns. Peer pending-action ingress rejects a truncated, inactive, or unknown route from the fixed 56-byte active-V3 SCALE prefix before any length-bearing vector decode, and only the inline-transfer route can reserve proof admission capacity. Persisted pending actions have a second startup admission layer after canonical state, bridge replay, staged ciphertext, and staged proof reload: the node rejects timestamp-bearing legacy rows and active-V3 semantic duplicates, then rebuilds the in-memory mempool by re-running proof-version, semantic route/payload/transfer-state, and resource checks against already accepted pending actions before `RwLock::new`, so inactive proof bindings, stale anchors, duplicate pending nullifiers, disabled inbound bridge receipts, missing sidecar ciphertexts, and resource-budget overflow are quarantined and removed from the pending-action tree before state publication; corrupt storage rows and hash mismatches still abort startup. Shielded coinbase is an explicit native action; if present, its amount must equal the block subsidy plus included transfer fees, and its commitment is appended to the same shielded tree as normal outputs. When local mining is configured with `HEGEMON_MINER_ADDRESS`, native work-template construction synthesizes that shielded coinbase before root preview, supply advancement, bridge-message extraction, or header preimage hashing; manually staged coinbase recipients are ignored on that local auto-reward path so they cannot redirect the configured miner reward. The executable subsidy schedule is Lean-conformance-checked against the release helper: `499429223` initial base units, `2102400`-block halving intervals under the current 60-second target, capped halving epoch, zero-height no-op, and permanent subsidy extinction after the capped shift. If a native block omits that action, no spendable supply is minted and `supply_digest` does not advance for the missing reward. Native block production, announced-block validation, and replay all use checked supply advancement and reject overflow instead of saturating the digest. Mining work-template construction also uses checked supply advancement: if pending actions would overflow the next supply digest, the template resets to an empty parent-root header before kernel-root, message-root, or pre-header construction. Native replay must turn failed expected-supply reconstruction into `SupplyDeltaInvalid` before block commitment admission, and generic PoW block application must compare checked expected supply against `block.header.supply_digest` before PoW admission, proof verification, or node insertion. Ordered action-stream planning is Lean-conformance-checked before memory replay, pending-action planning, or canonical-index rebuild can mutate state, so cross-action nullifier duplicates, inbound replay-key reuse, ciphertext/commitment count mismatches, and cumulative commitment-index overflow reject before roots or sled indexes are derived. The companion action-plan application gate is also Lean-conformance-checked: preview, memory apply, materialized planning, and canonical-index rebuild must reject missing or extra planned starts, planned-start drift from the current leaf cursor, and u64 commitment-index overflow before appending commitments, deriving roots, or deriving canonical index rows. Memory apply builds the next commitment tree on a clone and swaps it into live state only after the whole planned commitment batch appends successfully, so near-full-tree overflow cannot publish partial commitment-tree, nullifier, staged-marker, replay, or pending-action mutations. Decoded block-action validation is also Lean-conformance-checked as a composition layer: action hash/count admission, exact active-V3 decode and semantic duplicate rejection, route/scope admission, payload success, bridge replay duplicate checks, transfer ordering, and transfer state admission must accept in that order before decoded actions can be persisted or mutate state. Block-action decode now first applies a cheap byte budget for declared/payload action counts, per-action payload bytes, aggregate overflow, and aggregate action bytes, so malformed imported/replayed/synced blocks cannot reach action allocation or SCALE action decode over the configured caps. The composed replay order is Lean-conformance-checked as a block replay refinement, and the same production helper is called by mined-block import, announced-block import, and explicit-chain canonical branch replay. That helper, the memory planner, block artifact verification, and canonical-index rebuild now materialize inline/sidecar ciphertext bytes first; sidecar materialization checks presence, size cap, declared size, and ciphertext-hash binding before action-stream ciphertext counts, artifact tx construction, or canonical ciphertext rows are derived. The replay conformance vectors now include a Lean-generated transition trace, and Rust compares it against the production helper's traced stage sequence instead of checking only the final output. Lean also models a decoded-native-block projection surface that maps decoded carried supply, leaf cursor, nullifier state, bridge replay state, action rows, and commitment flags into the same projected replay theorem before inheriting supply equality, leaf-cursor equality, commitment-plan preconditions, nullifier uniqueness, and bridge replay-key uniqueness. The modeled raw ledger/tree projection now also maps decoded tree-transition inputs into accepted ledger/tree replay, inheriting commitment-root progression plus those same ledger replay facts. Lean now packages canonical publication as a separate refinement surface: accepted block-index reload, canonical-state reload, canonical reorg-chain admission, atomic commit-manifest admission, storage durability admission, and raw ledger/tree replay together imply the published canonical state carries replayed supply, leaf-cursor, commitment-root, nullifier, and bridge-replay uniqueness facts. The pending-action byte publication package composes accepted exact pending-action decode, accepted block-action decode, pending reload key/hash checks, action-hash admission, action wire-replay projection, and raw canonical publication, so the byte-admission surface carries exact parser, reload, action-hash, wire projection, replayed supply, leaf-cursor, commitment-root, nullifier, and bridge-replay facts together. Its tx-leaf theorem composes the same package with accepted native tx-leaf/canonical statement artifact facts, so byte admission, replay/publication, and statement/proof artifact binding are available as one Lean surface. The bridge and raw-ingress sidecar proof surfaces now compose accepted bridge amount/replay facts and accepted action-request/pending/staged sidecar predicates with that projected and raw-decoded projected replay theorem, so those packages inherit replayed supply equality, leaf-cursor equality, carried-state preconditions, canonical commitment-plan preconditions, final nullifier uniqueness, and final bridge replay-key uniqueness. The bridge mint/replay package now also carries accepted raw-ingress sidecar materialization, DA-root binding, semantic DA-root sourcing, wire-replay preconditions, and wire action-count equality; parser-internal arbitrary byte-decoder equivalence remains separate. Announced-block import now checks the decoded action root immediately after block-action decoding, then runs that replay/accounting/commitment gate before deeper payload and artifact validation so a forged body commitment cannot be masked by a malformed action payload; if the announced block wins fork choice, it enters the canonical branch through the atomic explicit-chain reorg commit instead of a separate pre-reorg block-record write. Nonwinning announced side branches persist through `persist_noncanonical_block_record`, and a reload regression checks that those block records remain hash-addressable after reopen without replacing canonical height indexes. Canonical branch replay now revalidates historical block metadata, checks decoded action roots before payload materialization, and re-runs native block-artifact verification before applying action effects, so durable historical side branches cannot be canonicalized as a proof cache. Mined-block import verifies final PoW metadata before the atomic mined-block sled commit, state publication, or broadcast, and commits the block record, height index, best pointer, canonical state/replay/ciphertext indexes, pending-action removals, and staged sidecar marker removals in one sled transaction before publishing the next in-memory state. The storage-durability admission slice adds an explicit `db.flush()` barrier after mined commits, winning reorg commits, startup canonical-index repair commits, nonwinning side-branch block-record writes, pending-action staging writes, DA sidecar staging writes, startup staged-sidecar cleanup and startup pending-action quarantine cleanup, and genesis bootstrap/marker-repair writes; Lean-generated vectors check the barrier's admission table, and blueprint bindings require those paths to propagate the barrier before publication, success, or open completion. The atomic commit-manifest admission slice separately checks that mined commits, winning reorg commits, startup canonical-index repair commits, and nonwinning side-branch block-record writes declare the expected row-family write, clear, and removal counts before record persistence or sled transaction execution. This prevents an invalid local seal, failed local mined-block commit, failed winning canonical reorg commit, failed nonwinning side-branch record persist, failed pending-action or sidecar stage, failed durability flush, failed historical replay artifact verification, failed ciphertext materialization, failed in-memory commitment batch application, or failed startup canonical-index repair plan from leaving partial in-memory commitment/nullifier/supply effects behind; sled transaction implementation correctness, operating-system fsync semantics, disk firmware behavior, and crash-consistency below sled remain separate assumptions. The formal-core blueprint gate now checks 223 declared implementation bindings across the critical no-counterfeiting, bridge witness, resource/sidecar, proof-admission, network, consensus-import, and native-node wiring paths, including generic PoW admission/miner-identity/supply-claim binding, consensus version-policy import gating, active P2P secure-channel key-schedule/frame protection, transaction statement-hash receipt derivation, transaction proof-wrapper admission, transaction proof-statement binding, pending-action key/hash reload plus startup/reorg semantic re-admission/quarantine and semantic duplicate rejection, live submit action-request projection/revalidation, staged-sidecar reload and cleanup, native codec admission, native bounded-request admission, native action-request projection admission, native sync canonical row body/action-root materialization, native sync bounded-request response-count admission, native bridge-message extraction, native action-state/stream effect planning, native action-plan application admission, native wire-replay projection admission, native supply advancement, coinbase, action-scope, block-action-ordering, payload, and transfer-state admission, block-action validation, block-artifact binding/replay verification, bridge witness backscan/export admission, RPC unsafe-method/timestamp/block-row/wallet-archive/mining-thread/sync/mineable-action admission with dead-filter and non-preserving-map rejection, resource-budget and sidecar-upload admission before mempool/DA staging mutations, bridge long-range proof-shape acceptance, proof-policy/native tx-leaf/receipt-root/recursive-block admission, consensus statement-anchor admission, and block-tree transition, block replay refinement, nonwinning side-branch persistence, mined-work/PoW mutation and atomic mined-block commit ordering, native storage-durability barrier propagation, native atomic commit manifest admission, canonical-index rebuild planning, atomic canonical reorg commit ordering, startup reload/publication propagation, startup canonical-index repair commit wiring, RISC Zero inbound verifier propagation, and inbound bridge receipt-output admission propagation, verified inbound bridge receipt mint/replay policy gating, commitment-tree append certificate replay, Lean-vector-checked commitment-tree append mutation, and accepted raw-ingress append-publication packaging through the executable action-plan row-start model. It also enforces 150 call-order constraints covering 367 edges, 173 result obligations, and 135 dominance constraints covering 334 dominance edges, including checked statement-hash derivation before tx receipt construction, exact native decode before sync/block-action semantic validation or mutation, materialized ciphertext planning before replay/memory effects, replay-before-payload/artifact/persistence/publication/reorg, consensus version policy before proof verification or fork/vote mutation, generic PoW admission/supply/miner checks before proof verification and node insertion, proof-policy-before-backend verification work, secure-channel derivation before active P2P encrypted frame use, resource/sidecar admission before mempool/DA tree writes and staged map publication, bridge-message extraction before message-root/witness/backscan work, bridge witness export admission before witness-output/proof construction, sync response count before block sorting, canonical sync block materialization and action-root verification before response rows, strict submit-action request projection before submit-action staging, RPC unsafe-method classification before submit-action staging, RPC mining-thread parsing before start-mining, timestamp metadata loading before timestamp rows, block-row materialization before chain RPC rows, wallet archive row decoding before wallet RPC rows, RPC byte parsing before DA staging, mineable selection and header-MMR history loading before work construction, old canonical chain loading before reorg replay/orphan recovery/commit/publication, reorg pending semantic re-admission before reorg persistence/publication, PoW-before-mined-commit/publication/broadcast, atomic commit-before-publication, storage flush-before-publication/success, rebuild-plan-before-reorg/repair commits, and reorg commit-before-publish. The ordered action stream must accept before supply advancement, and the resulting expected supply must match the block commitment admission before replay can be treated as valid. The consensus supply invariant is the replay rule itself: every accepted header claim must equal `parent_digest + minted + fees - burns` under checked 128-bit arithmetic, so forged supply claims are rejected before the block can extend the accepted PoW chain.
* Import verifies every ordered native `tx_leaf` against the block’s canonical statement, state roots, kernel roots, `nullifier_root`, and `da_root` derived from the block body and parent state. New blocks reject `proven_batch`, `block_artifact`, and legacy commitment-proof payloads; historical recursive payloads are accepted only through compatibility replay.

This keeps the product path honest: native shielded transactions are now matched by native block verification instead of a hidden inline-required fallback.

Accepted shielded-transfer action-order preimages are Lean/vector checked as `binding_hash || nullifiers` for inline and compatibility sidecar encodings. Non-transfer action-order preimages are now Lean/vector checked as `non-transfer || family_id || action_id || semantic_hash || nullifiers`, where the semantic hash zeroes local arrival metadata and embedded raw identity. The historical SCALE field `received_ms` remains decode-compatible, but every active V2 local, peer, mempool, persisted-row, block, startup, and reorg route requires it to be exactly zero before action hashing or persistence. Local arrival time is not part of the active action identity; block timestamp selection remains a separate local-clock input. Ordering/resampling helpers with nonzero timestamps are compatibility models only. Mineable selection is Lean/vector checked against production `select_mineable_actions`: valid inline transfers remain mineable, while every sidecar transfer and candidate-artifact action is rejected by the active V2 route gate. Sidecar materialization vectors exercise decode-compatible helper behavior only. BLAKE2/hash security and global miner fairness policy remain separate assumptions.


The newer pending-action byte parser refinement makes the row-count part of that package explicit: accepted block-action decode proves declared transaction count equals the actual action-payload count, accepted wire replay proves projected action rows equal accepted action count, and the publication theorem derives projected-row agreement from those facts plus the production declared-count binding instead of taking row agreement as an assumption. The production field-row package now also proves that row projection carried accepted exact pending-action and block-action decode, so trailing or noncanonical bytes cannot be treated as if they had decoded/materialized/canonical publication rows.

The raw-ingress pending-action publication refinement now composes that byte-publication package with raw-ingress sidecar publication over the same raw ledger/tree replay input. Its stronger tx-leaf theorem carries the native tx-leaf/canonical statement artifact package on that same path, so sidecar availability and size agreement, DA-root binding, accepted ledger/tree replay, replayed supply, commitment-root publication, final nullifier/replay uniqueness, and statement/proof artifact binding can be reviewed as one accepted surface. This is still a predicate-composition boundary, not parser-internal byte equivalence, proof soundness, hash security, DA availability, or full native-node equivalence.
The raw-ingress bridge pending-action publication surface now also has a canonical-publication theorem that carries Hegemon-side bridge payload authorization, decoded amount equality, raw pending-action publication, raw/canonical supply replay, commitment-root publication, and replay-set uniqueness without requiring external receipt/PQ verifier soundness. Its authorized bridge asset-delta theorem binds a decoded non-native bridge asset surface to that same canonical publication package, proving the authorized bridge asset delta equals the decoded payload amount while the direct native mint delta remains zero. Its final-replay theorem now consumes named imported-replay projection facts instead of a loose replay-set equality: the projection package binds the freshly imported replay set to the canonical replay witness, proves the exact replay key remains in the final published replay set, and proves final-state reimport rejects with `bridgeReplayDuplicate`. Accepted startup bridge-replay reload can feed that same projection package through named loaded/projected/imported reload facts. The replay variant separately adds inbound receipt admission, native backend review posture, and explicit external receipt/PQ verifier soundness, so bridge verifier soundness remains a named assumption rather than an implicit claim.

`accepted_bridge_imported_replay_projects_to_canonical_initial` names the imported replay set to canonical-initial replay-set projection used by that surface. `accepted_inbound_bridge_raw_ingress_canonical_publication_from_mint_replay_policy` now joins the raw-ingress bridge surface to the abstract `Bridge.MintReplayPolicy` decision table. It carries the policy replay-key import, immediate duplicate rejection, authorized non-native bridge asset delta, zero direct native mint, final canonical replay membership, final-state duplicate rejection, and canonical supply replay with an explicit byte-key/native-key projection premise until the production PQ-clean bridge mint decoder is bound. The executable policy now checks consumed replay state read-only, rejects consumed keys before disabled authorization, and imports fresh replay keys only after mint authorization plus amount/range binding accepts. The release-disabled bridge theorem family additionally proves that when the policy receipt-verification bit reflects the disabled release RISC Zero verifier, receipt-mint policy rejects before replay or mint and cannot construct raw-ingress bridge mint-replay policy publication facts.
The new raw-ingress full-byte review surfaces make that theorem stack less nested. `Hegemon.Native.RawIngressActionHashTxLeafPublication` exposes action-hash count, hash-match, and uniqueness facts alongside full tx-leaf statement/artifact facts. `Hegemon.Native.RawIngressDaSidecarCanonicalPublication` packages DA sidecar publication and raw canonical publication over the same raw witness, including proof sidecar metadata and byte-bound facts. `Hegemon.Native.RawIngressFullBytePublicationSurface` flattens parser exactness, action-hash admission, wire replay, DA publication, canonical replay, bounded tx-leaf artifact shape, explicit parser-to-canonical projection assumptions, and full statement artifact facts into one top-level review record. Its production-projection theorem connects accepted decoded payload rows to validated action rows, materialized action/payload rows, and wire replay rows through named projection facts, and its field-projection theorem lifts ordered decoded/validation/materialized/planned/wire/canonical row equality through the same boundary. `Hegemon.Native.PendingActionByteReplayRowCountBinding.accepted_pending_action_raw_bytes_bind_production_field_projection_rows` now packages that accepted exact-decode/projection-evidence production field projection surface directly at the pending-action byte boundary, and `pending_action_raw_byte_projection_requires_canonical_decode` proves the package implies accepted exact decode for both pending-action and block-action bytes. Rust conformance gates now include Lean-generated pending-action field-projection vectors for sidecar/bridge/candidate/cumulative-index row order and row content, and cover current `NativeBlockMeta.action_bytes` full-field decode, route payload projection, validation-step projection, sidecar materialization, planning, wire projection, exact canonical index rows for rebuild and served sync ranges, replay-set row persistence, mined coinbase import from exact action bytes through atomic commit rows, canonical rebuild rows, and startup replay rows, trailing-byte action rejection before canonical-index row projection, plus exact-decodable action-byte drift rejection on announced import, startup replay, reorg replay, and sync `block_range`. `Hegemon.Native.NativePublicationRowEquivalence` names the row-equivalence package and composes it with accepted mined-block commit publication facts. `Hegemon.Native.CommitmentTreeContentRefinement` projects the same field evidence into exact canonical replay-set and ciphertext content, so canonical nullifier rows equal ordered decoded nullifiers, canonical bridge replay rows equal ordered planned replay keys, and canonical ciphertext index/archive rows equal the ordered decoded/planned ciphertext surfaces. `commit_mined_block_atomically` also rejects exact-decodable metadata/action-byte drift before sled mutation, so future mined-commit callers cannot publish rows from a different action slice. These are mostly zero-runtime-cost theorem packages; the only runtime addition here is a cheap pre-transaction mined action-byte equality check. Parser internals, cryptographic security/equivalence, DA availability, proof soundness, storage durability, and complete native-node equivalence remain explicit assumptions.

`Hegemon.Native.AcceptedBlockAdmissionSafety` packages the same raw-ingress full-byte publication facts into accepted-block and canonical admission-safety certificates. The certificates carry exact decode preconditions, sidecar and DA-root binding, statement/root binding, accepted ledger/tree replay, commitment-root publication, replayed supply and leaf cursor, final nullifier uniqueness, final bridge replay uniqueness, tx-leaf artifact/statement facts, ciphertext gates, and explicit parser/hash/proof/DA/storage/native-node residual assumptions. They are zero-runtime-cost review theorems over accepted predicates; they are not a substitute for the remaining parser, hash/crypto, proof-system, storage, DA-availability, and complete native-node refinement work.
`Hegemon.Native.NativePublicationRowEquivalence.accepted_native_publication_path_family_binds_native_publication_rows` additionally packages raw ingress, mined commit, announced import, sync import, reorg replay, canonical-index rebuild, `block_range`, and startup repair row-equivalence facts into one path-family review theorem, while leaving path-specific byte construction to the existing Rust gates. `Hegemon.Native.CommitmentTreeContentRefinement.accepted_native_publication_path_family_binds_commitment_replay_content` now lifts the exact ordered commitment values/indexes, nullifier rows, and bridge replay keys through that whole path family, and `accepted_native_publication_path_family_binds_ciphertext_content` lifts exact ciphertext index/archive content through the same path family. Positive mined/startup publication of accepted inbound bridge replay rows remains blocked on the future PQ-clean bridge verifier fixture.

`Hegemon.Native.CommitmentTreeContentRefinement.raw_ingress_full_byte_field_projection_binds_ledger_integrity_publication` is the current combined ledger-integrity certificate at raw ingress. It packages field projection, ledger/tree replay, replayed supply, commitment-root and leaf-cursor publication, final nullifier and bridge replay uniqueness, exact canonical commitment/nullifier/bridge rows, ordered decoded content, and append-summary index/count agreement over one witness without adding runtime work. Parser internals, hash/security equivalence, proof-system soundness, storage durability, and full native-node refinement stay explicit.
The following sidecar-materialization theorems and vectors are decode-compatibility/research surfaces. Active native V2 rejects sidecar actions at both mempool and block policy, so none of these packages authorizes a deployed sidecar transaction or overrides the inline-only consensus rule.
`Hegemon.Native.MaterializedSidecarDaBlobPublication` adds the next DA publication review layer: accepted sidecar materialization, wire replay rows, production decoded/validated/materialized projection rows, candidate DA-root binding, proven-batch DA-root binding, recursive semantic DA-root sourcing, native tx-leaf ciphertext hash and payload-hash binding, accepted ledger/tree replay, commitment-root publication, replayed supply, and final replay-set uniqueness are packaged together. Its production-projection theorem lifts decoded/validated/materialized/wire row agreement through the materialized DA surface, and formal-core regressions check canonical-index rebuild, sync `block_range`, archive-backed sidecar replay, and mined commit/startup rows against the same decoded/materialized/planned/wire action stream or committed action-byte body. Sync `block_range` now also evaluates a Lean-conformance-checked outbound publication table before returning peer-visible rows: the served count, first/last heights, height continuity, previous-parent anchor, parent continuity, canonical-row verification, and non-genesis action-body verification facts must match the admitted range. Canonical replay, artifact verification, memory replay, reorg replay, startup repair, and startup reopen validation now materialize committed sidecar ciphertexts from the canonical archive after staged DA cleanup, while still rechecking action hash and size binding; the reopen regression corrupts the archive and requires startup to fail closed. It still does not claim materialized-row-to-`Transaction::new` equivalence, consensus DA blob construction equivalence, DA-root hash/security equivalence, DA availability, proof soundness, or full native-node equivalence are discharged.
`Hegemon.Privacy.NativeSidecarObserverSurface` connects that materialized sidecar publication surface to the native observer privacy boundary. The theorem carries sidecar availability and size agreement, wire replay DA-row binding, tx-leaf ciphertext hash/payload-hash publication, statement/proof ciphertext-vector binding, all-active projected-DA privacy-game facts, and the all-active open-assumption decrypt-to-commitment boundary on one accepted surface. `Hegemon.Privacy.PqTransportPrivacyBoundary.accepted_pq_kem_materialized_sidecar_ciphertext_privacy_boundary_seed_hardened_residual_certificate` now composes that accepted sidecar witness with the seed-hardened PQ KEM transcript/KDF certificate and keeps primitive security, OS RNG quality, parser/wire exactness, raw-wire indistinguishability, and privacy-policy assumptions as explicit residuals. The companion native regression changes only pending-action arrival time and requires the semantic hash, materialized ciphertext/replay key, and consensus transaction observer fields to stay unchanged, so timing metadata does not silently become part of the materialized privacy projection. ML-KEM/AEAD/KDF/RNG assumptions, raw-wire indistinguishability, simulator zero knowledge, wallet/network metadata privacy, and hash security remain explicit.
`Hegemon.Native.MaterializedConsensusDaBlobRefinement` specializes those formerly opaque materialized-row and DA-blob assumptions into concrete Lean relations: ordered materialized transfer action rows feed payload rows, payload rows feed consensus `Transaction::new` rows, the resulting consensus DA payloads have exact `Consensus.DaRoot.transactionBytes`/`daBlob` bytes, and explicit u32 transaction/ciphertext length bounds match the production encoder casts. The concrete `transactions.map consensusDaPayload` to `Consensus.DaRoot.daBlob` path is now proved directly, and the projection-row theorem derives the transfer-filtered transaction row package from the raw-ingress production projection facts before applying that DA-blob theorem. The integrated SmallWood/materialized-transfer theorem then composes that concrete DA package with the same materialized publication witness as the transfer no-theft certificate, carrying SmallWood verifier export facts, exact public-authorized per-asset delta equality, native-policy-authorized stablecoin exception facts, native live authorization facts, accepted-block admission safety, and the open-assumption native sidecar ciphertext privacy/decrypt-to-DA boundary on one witness. The end-to-end boundary theorem packages replayed supply, ledger/tree replay, commitment-root publication, nullifier/replay uniqueness, no-theft/input-slot authorization, SmallWood export, authorized asset delta, stablecoin exception authorization, concrete DA-blob refinement, statement/proof gates, ciphertext publication, sidecar materialization, u32 bounds, admission safety, and explicit privacy residuals into a single review certificate. A formal-core Rust gate exercises the sidecar transfer path through production materialization, consensus transaction construction, DA blob bytes, and DA root computation.
`Hegemon.Native.MaterializedTransferNoTheftPublication` composes that materialized DA publication surface with the decoded transfer no-theft boundary. The resulting package keeps materialized sidecar rows, candidate/proven-batch/recursive DA-root binding, tx-leaf ciphertext hash/payload-hash binding, accepted ledger/tree replay, replayed supply, commitment-root publication, final replay-set uniqueness, active-input no-theft, and total input-slot authorization on the same tx-leaf/statement/replay witness. The same surface now also exposes the canonical authorized per-asset delta value, the public non-native nonzero stablecoin-exception consequence, the full stablecoin mint exception payload surface carrying policy hash/oracle/attestation/version plus statement/proof-binding rows, selected output-slot statement/proof artifact rows, and authorized-stablecoin anti-mismatch facts that preserve public/bound/statement/proof-binding policy metadata and reject unauthorized or mismatched authorized payload surfaces. The materialized publication path now also has a constructor from packaged canonical spend-boundary facts and a SmallWood/native-policy certificate theorem that consumes `SmallWoodPublicStatementVerifierExportFacts` plus accepted native stablecoin policy authorization to carry exact public-authorized delta equality, native policy-authorized stablecoin exception surface, and native live authorization facts on the materialized DA publication record. `Hegemon.Native.TxLeafCanonicalSurface.tx_leaf_action_accepts_implies_stablecoin_payload_matches` separately names the production-bound tx-leaf/action stablecoin payload equality gate, `Hegemon.Native.StablecoinPolicyAuthorization` pins the cheap import-time manifest authorization table for that payload, and `Hegemon.Native.StablecoinPolicyLiveAuthorization` instantiates the higher `LiveStablecoinPolicyAuthorizes` predicate only when the production-authorized payload exactly equals the canonical public stablecoin payload while also proving not-live policies cannot authorize that exact payload. Together these tie materialized transfer publication to asset-isolation and output-binding review facts without adding proof-verification work. They still keep deployed verifier soundness, replayed dynamic stablecoin policy/oracle/attestation state, witness extraction, DA availability, hash security, storage durability, and complete native-node equivalence explicit.
`Hegemon.Transaction.CanonicalVerifierBoundary` packages wrapper, public-field, statement, proof-binding, slot, balance, and stablecoin facts on one canonical transaction surface. `SmallWoodProductionConstraintRefinement` evaluates the generated active/stable sparse linear tables and nonlinear program into same-witness production equation relations. Reaching canonical transaction semantics requires the explicit semantic-refinement evidence bundle. `HegemonCrypto.SmallWood.ProductionAcceptanceClosure` accepts a caller-supplied modeled-verifier record; `SmallWoodCmsQrom` proves a separate ideal logical-QROM bound; and `ProductionSupplyChain` carries independently verified proofs, canonical block identity, ordered fees, coinbase, and claimed supply only after caller-supplied extraction/semantic evidence and Poseidon2 output-security premises. Deployed SHA-512 QRO instantiation, probability-to-production composition, primitive hardness, and arbitrary compiled Rust/compiler/machine refinement remain open.
The bridge raw-ingress publication surface additionally packages inbound bridge payload authorization, decoded amount authorization, fresh one-shot replay import, raw pending-action byte publication, canonical publication, inbound receipt admission preconditions, native backend review preconditions, and explicit external receipt/PQ verifier soundness over the same raw ledger/tree replay witness. This keeps replayed supply, commitment-root publication, final nullifier/replay uniqueness, and bridge replay duplicate rejection visible together while still not claiming external receipt soundness or future PQ verifier soundness has been proved.

The raw-ingress bridge pending-action publication layer composes that pending-action publication surface with accepted inbound bridge payload authorization, decoded amount authorization, decoded non-native asset authorization, zero direct native mint delta, one-shot replay import, duplicate replay rejection, commitment-root publication, replayed supply, final nullifier uniqueness, and final bridge replay-key uniqueness on the same raw ledger/tree replay witness. The CashVM bridge adapter follows the same decoded mint-payload policy before constructing a CashVM output: exact decode, destination, nonce, nonzero recipient, nonzero amount, amount bound, and non-native asset checks all precede token-category and recipient-hash binding. This closes the current formal bridge review gap between decoded bridge mint/replay safety and raw pending-action publication, while still leaving external receipt soundness, future PQ-clean receipt-verifier soundness, arbitrary-byte decoder equivalence, hash security, DA availability, and full native-node equivalence as explicit assumptions.

The DA/sidecar replay theorem now also composes accepted sidecar/artifact predicates directly with raw-decoded projected replay, exposing accepted replay over raw replay inputs, replayed supply equality, replayed leaf-cursor equality, commitment-plan preconditions, raw carried-state preconditions, and final replay-set uniqueness. Raw-ingress sidecar replay now has a first-class `RawIngressLedgerTreePublicationFacts` theorem package that names the accepted ledger/tree replay, commitment-root publication, sidecar availability and size agreement, DA candidate/proven-batch/semantic binding, replayed supply, replayed leaf cursor, carried-state, commitment-plan, and replay-set uniqueness obligations for production review. The bridge mint/replay package now composes accepted inbound payload authorization, decoded amount equality, zero direct native mint delta, and one-shot replay import with that same raw-ingress ledger/tree publication package, so bridge reasoning also carries commitment-root publication and final replay-set uniqueness at raw ingress. This is still an admitted-predicate composition, not arbitrary-byte decoder equivalence, external receipt soundness, or a DA availability proof.

---

### 2.7 Native proof backend and historical aggregation

For the fresh-chain 0.10.0 line, the shipped shielded path is native end to end: wallets emit native `tx_leaf` artifacts, the runtime verifies each artifact independently, and new blocks do not carry a recursive block artifact. The retained `circuits/superneo-*` workspace supports the native transaction-proof backend and research tooling; it is not an active block-aggregation requirement. Historical recursive artifacts remain verifier-only compatibility data.

That stack is intentionally split into a Hegemon-owned relation layer (`superneo-ccs`), a backend trait layer (`superneo-core`), Goldilocks pay-per-bit witness packing (`superneo-ring`), a direct in-repo folding backend (`superneo-backend-lattice`), Hegemon-specific relations (`superneo-hegemon`), and a benchmark CLI (`superneo-bench`). The first real relation is a transaction-proof receipt relation rather than a full transaction AIR port. That is deliberate: any future compression win has to come from a post-proof primitive that sits after tx proving, not from re-running the hot witness path in another proof system.

The current backend is the structural native candidate `goldilocks_128b_structural_commitment`. It is the only in-tree native backend family still treated as live engineering surface, not accepted production cryptography. Its manifest-owned parameter set binds the exact transcript domain, challenge schedule, commitment geometry, and spec identity; setup rejects overclaims against the computed security floor; tx-leaf artifacts carry the public tx view, serialized STARK public inputs, STARK proof bytes, the derived lattice commitment, the native leaf proof, and an explicit proof-backend byte; verification fail-closes on missing or noncanonical backend encoding, mismatched `spec_digest`, malformed public bytes, STARK proof failure, or deterministic commitment mismatch. The tx-leaf wrapper keeps a process-local setup cache keyed by `(parameter_fingerprint, spec_digest)` so independent transaction proofs do not repeat identical setup while refusing cross-parameter reuse. The live claim is tied to the deterministic public-witness commitment path and an exact bounded-kernel Module-SIS reduction for the implemented bounded message class plus one coefficient-space Euclidean SIS estimate: active-block security counts transaction transcript soundness and the estimator-backed commitment-binding floor, with no receipt-root or block-aggregation composition term. The exact protocol surface is captured in [docs/crypto/native_backend_spec.md](docs/crypto/native_backend_spec.md), the reduction note lives in [docs/crypto/native_backend_commitment_reduction.md](docs/crypto/native_backend_commitment_reduction.md), the code-derived claim model lives in [docs/crypto/native_backend_security_analysis.md](docs/crypto/native_backend_security_analysis.md), and the reproducible review package remains under [audits/native-backend-128b](audits/native-backend-128b). Its verifier compares packaged source bytes and executable modes directly with immutable `HEAD` tree blobs, and archive extraction rejects special files plus case-folded, Unicode-normalized, Windows-invalid, or filesystem-equivalent member names before writing. CI and release workflows run `scripts/check_native_backend_release_posture.sh` so this family remains `candidate_under_review` / `structural_candidate` unless a separate accepted external-review artifact is deliberately added and the stricter release mode is used; `Hegemon.Native.NativeBackendReleasePosture.accepts_iff_release_posture_preconditions` and its generated vectors prove that release-posture decision table against the packaged review claim. Blueprint target review is acceptance of the CI-gated statement/evidence shape, not external cryptographic acceptance. The active `v8` spec keeps the `512KiB` native tx-leaf proof admission cap. Any retained `verified_leaf_aggregation` claim is historical review metadata and is not part of active block validity, bandwidth, or security accounting.

On the product side, authoring emits no `recursive_block_v1` or `recursive_block_v2` artifact. The old V1 and V2 parsers and semantic verifiers remain only so an upgraded node can replay historical blocks without resetting the chain. Their measured widths, caps, and admission models are compatibility facts, not active throughput costs or production authoring targets.

The product routing layer uses `InlineRequired` for new blocks: every transfer supplies its canonical native transaction proof and both `proven_batch` and `block_artifact` are absent. `ArtifactRoute`, `RecursiveBlockV1`, `RecursiveBlockV2`, `ReceiptRoot`, and `SelfContainedAggregation` remain wire-compatible historical vocabulary only.

Import verifies the ordered native leaves once and applies their canonical claims directly. Historical recursive blocks reuse that verified stream before running the compatibility aggregate verifier, avoiding duplicate leaf verification without making aggregation part of new block validity.

The experimental relation layer is deliberately narrow. `TxLeafPublicRelation` remains the public bridge over nullifiers, commitments, ciphertext hashes, balance tag, version binding, and serialized verifier inputs. `NativeTxValidityRelation` consumes `TransactionWitness` directly, checks witness semantics and Merkle membership, derives the canonical public-input object without invoking a retired transaction backend, and feeds the native `TxLeaf` baselines. Product routing accepts only SmallWood proof artifacts; retained alternate relation code is diagnostic or benchmark-only and is absent from the shipped node dependency graph.

---

## 3. Ledger model: one PQ shielded pool, no transparent pool

### 3.1 Objects: notes and nullifiers

We keep the shielded-note mental model, but trimmed:

* A **note** is a record:

  * `value` (e.g. 64-bit or 128-bit integer)
  * `asset_id` (for a MASP-like multi-asset pool)
  * `pk_view` (recipient’s viewing key material, see below)
  * `rho` (per-note secret)
  * `r` (commitment randomness)
* The chain stores only:

  * a **commitment** `cm = Com(value, asset_id, pk_view, rho; r)` (48-byte, 6-limb encoding),
  * a Merkle tree of note commitments,
  * a **nullifier** `nf` when the note is spent (48-byte, 6-limb encoding).

The ZK proof shows:

* “I know some opening `(value, asset_id, pk_view, rho, r)` and nullifier secret `sk_nf` such that:

  * `cm` is in the tree,
  * `nf = PRF(sk_nf, rho, position, …)`,
  * total inputs = total outputs (value-conservation),
  * overflow conditions don’t happen.”

No ECDSA/EdDSA/RedDSA anywhere; the “authorization” is just knowledge of `sk_nf` inside the ZK proof.

Note: the switch to 6-limb 48-byte commitment/nullifier encodings is protocol-breaking. Any chain spec
that adopts this encoding requires a fresh genesis and wiping `node.db` plus wallet stores.

### 3.2 Transaction structure

A transaction includes:

* List of **input nullifiers** `nf_i`.
* List of **new note commitments** `cm_j`.
* Encrypted **note ciphertexts** for recipients (KEM+AEAD).
* One or more **STARK proofs** attesting the statements above.

Consensus checks:

* All `nf_i` are unique and not previously seen.
* STARK proofs verify.
* Block value balance is respected (including fees and issuance).

The PoW fork mirrors conventional PoW mechanics so operators can reason about liveness intuitively:

* Block headers expose an explicit `pow_bits` compact target, a 256-bit nonce, and a 128-bit `supply_digest`. Miners search over the nonce until the PoW work meets `target(pow_bits)`. A zero mantissa or compact encoding that decodes to target zero is invalid, and every PoW header must carry the seal
  (there is no “missing” difficulty case between retargets).
  Active fresh-chain native metadata carries no miner public key, signature, or commitment. Native block authority is proof of work
  plus the canonical block/action rules; reward ownership is expressed by the canonical shielded coinbase action. Removing the
  authority-free identity envelope saves its serialized bytes and an ML-DSA sign/verify per block while eliminating randomized-signature
  body malleability. Exact legacy unsigned/signed V1 and unreleased identity-bearing V2 metadata grammars are decoded only far enough
  to return an actionable fresh-genesis rejection and are never upgraded into active metadata. Generic consensus/P2P identities remain
  separate from this native active-V2 rule.
* Difficulty is selected by a source-owned chain/height schedule. Release v0.11.4
  schedules the live pre-mainnet upgrade at H18,660; historical and
  unscheduled networks retain `RETARGET_WINDOW = 10`, the first-boundary launch
  exception and the ×¼…×4 legacy adjustment. Once an activation height H is
  reached for the existing pre-mainnet chain ID, native V2 headers use ASERT
  every block with a 60-second interval and one-hour half-life. The fixed
  reference target and height are those of H−1 on the relevant branch; its
  parent's timestamp (H−2) is the time origin. The candidate block timestamp
  does not determine its own target. Full nodes require exact expected bits and
  height-specific header rules in mining, import, sync, restart and reorgs.
  Genesis manifest, chain ID, wallet pins, transaction proofs and reward rules
  stay unchanged. A bounded, process-local ancestry cache accelerates sequential
  lookups without persisting a new trust anchor. Cold lookups advance at most
  128 links per call and resume through bounded local scheduling state;
  deferred announcements release their import slot and rejoin the fair queue.
  This does not impose a consensus history cutoff. Standard ASERT does not ease
  the target during a blockless gap. The `asert-rehearsal` build feature activates
  only the legacy development identity at height 20 and never pre-mainnet.
  See [the ASERT upgrade specification](docs/consensus/ASERT_UPGRADE.md) for exact
  arithmetic, qualification commands and the separate activation decision.
* A PoW block may carry one shielded coinbase action, and if present it must be the final action; omitting it deliberately forfeits
  subsidy and fees. Multiple, first, or middle coinbases reject before proof/DA work. The coinbase spells out how many native units
  were minted and how many fees were aggregated. Consensus enforces
  `minted ≤ R(height)` under the selected epoch-budget schedule in `consensus/src/reward.rs`.
  The initial subsidy is 5 HGN, epochs contain 2,100,000 blocks, and integer prefix differences distribute each
  epoch's remaining-budget allocation exactly; height 0 mints nothing. The 60-second target does not make epochs timestamp-selected.
  Shielded transfer `fee` values are interpreted as optional miner tips, so `fee = 0` remains valid and any provided tip is paid
  to the miner through the shielded coinbase note rather than a transparent balance credit. Nodes update the running
  `supply_digest = parent_digest + minted + fees − burns` inside a 128-bit little-endian counter that
  rejects underflows/overflows and compare it against the header before accepting the block. For current native HGN,
  the counter adds subsidy plus recycled fees when coinbase is present and is unchanged without it; there is no
  separate native burn action. It is gross accounting, not circulating supply or a value capped at 21M. The Lean supply-chain invariant
  models those accepted header claims as an ordered replay, proves counterfeit claimed supply cannot validate against the executable
  deltas, and now connects accepted native transaction-chain deltas and canonical no-theft/public-field boundary facts to claimed-supply steps under an explicit fee/native-delta binding. It exports examples checked against the production PoW supply transition helper. Coinbase metadata that omits the
  balance tag or references an out-of-bounds transaction index fails validation.
* Ciphertext data availability is bound via `da_root` and deterministic parameters in the header. The block’s ciphertext blob is serialized in
  transaction order with length prefixes, erasure-coded with 1D Reed–Solomon (`p = ceil(k/2)` parity shards over `k` data shards),
  and Merkleized with BLAKE3 under `da-leaf`/`da-node` domain tags. Active V2 receives the full inline block body, derives the
  smallest canonical tier in `[1 KiB, 4 KiB, 16 KiB]`, recomputes the exact encoding/root, and rejects metadata or alternate-tier
  drift. `da_getChunk` is a bounded shard/opening service primitive; the shipped node does not yet schedule randomized sampling,
  so sampling-detection probabilities are conditional/future claims. The erasure code covers transfer ciphertext bytes only;
  transaction proof/action bytes are authenticated by the identity-free schema-3 chunked block-body locator and action root, not made reconstructable by
  this DA code. The unreleased identity-bearing schema 2 is rejected rather than upgraded. A known block receives no sync/fork-choice
  credit until its received locator exactly matches a freshly encoded stored canonical body in the bounded blocking import path;
  block-hash-keyed send-cache state is not trusted for that comparison. Range responses enter a metadata-only fair queue before
  sled loading: one outstanding request per peer, two active loaders globally, and a retained-plus-transient maximum-body reservation
  per loader bound decode/encoding memory while the async receive loop remains live. Sync scheduling and response bookkeeping read a
  compact `(height, block id)` tip snapshot rather than cloning the canonical action body; maximum-size blocks therefore do not turn a
  scalar Tokio-loop check into a 64 MiB copy. Sidecar transfer carriage remains decode-compatible research code but is inactive under V2’s inline-only policy.
* Timestamp guards match the implementation: the header time must exceed the median of the prior 11 blocks and be no more than
  90 seconds into the future relative to the local clock; nodes may re-evaluate future-dated candidates as time advances but
  still reject any header that remains beyond the skew bound or fails median-time-past.
* Block template helpers in `consensus/tests/common.rs` show how miners wire these fields together: compute the note/fee/nullifier
  commitments, attach the coinbase metadata, recompute `supply_digest`, and only then sign + grind the header.

No transparent outputs; everything is in this one PQ pool from day 1.

Native RPC endpoints expose that state machine so operators can monitor the same fields remotely. `/health`, `hegemon_consensusStatus`, and the compatibility `chain_*`/`system_*` methods report hash rate, mempool depth, stale share rate, best height, and compact difficulty values. The current native schedule starts at 5 HGN per block and uses 2,100,000-block epoch budgets at the 60-second target; `TOKENOMICS_CALCULATION.md` distinguishes this implementation from the historical parameterized proposal. Blocks with an explicit shielded coinbase update the header’s `supply_digest`; empty/no-reward native blocks leave it unchanged. The quickstart playbook in [runbooks/miner_wallet_quickstart.md](runbooks/miner_wallet_quickstart.md) walks through querying those endpoints before wiring wallets to the node API. Proof verification is mandatory on production and development node imports; attempts to disable it are logged and ignored rather than changing block validity.

### 3.3 Shielded stablecoin issuance

Stablecoin issuance and burn are modeled as a non-native MASP asset that lives entirely inside the shielded pool. Instead of exposing a transparent mint, the transaction circuit allows a single asset id to carry a non-zero net delta, but only when the proof binds to a protocol policy hash plus the latest oracle and attestation commitments. The native policy identity is now the exact 61-byte SCALE tuple hashed by native-output-length RFC 7693 BLAKE2b-384 under the framed `hegemon.kernel.stablecoin-policy.v2` domain, yielding one 48-byte value. The balance kernel and production verifier reject native asset id, external padding sentinel, and the Goldilocks padding-field alias as stablecoin issuance assets before any mint exception is applied. Native admission consumes that exact policy hash and fail-closes enabled stablecoin payloads unless a plausible active manifest entry also satisfies lifecycle, freshness, dispute, issuance, and cap predicates. This hash migration is not successor-proof authority: the current kernel global root excludes stablecoin policies, the source manifest authorizes no live policy, and `HX448C02` accepts a caller-supplied manifest view without constraining equality to consensus state. A production state writer, authenticated manifest/root binding, oracle freshness source, fresh release identity, and refinement evidence remain required.

Issuance and burn therefore stay shielded: the proof shows `inputs - outputs = issuance_delta` for the stablecoin asset, and the runtime accepts the binding only through the unsigned proof-native lane. Wallet tooling assembles the binding from the active protocol state and submits it through the Hegemon shielded RPC, not through a signed account extrinsic. Normal stablecoin transfers do not require a binding, but they still ride the same MASP rules and never leave the privacy pool.

---

## 4. Addresses and keys (PQ shielded-address model)

A full wallet issues public destinations. A watch-only wallet can scan supported ciphertexts, but its viewing material cannot supply the seven spend-derived authorization words needed for a v5 address.

### 4.1 Secret key hierarchy

```mermaid
flowchart TD
    ROOT[256-bit wallet root] -->|spend| SPEND[Spend key]
    ROOT -->|view| VIEW[View key]
    ROOT -->|enc| ENC[Encryption seed]
    ROOT -->|derive| DIV[Diversifier key]
    VIEW --> IVK[Incoming viewing key]
    ENC --> IVK
    DIV --> IVK
    IVK --> SCAN[Note scan keys]
    SPEND --> AUTH[Full V8 authorization]
    SPEND -->|Nullifier PRF output| FVK[Full viewing key]
    IVK --> FVK
    VIEW --> RECIP[Recipient words]
    DIV -->|Indexed diversifier| RECIP
    ENC --> KEM[ML-KEM-1024 public key]
    DIV -->|Indexed diversifier| KEM
    AUTH --> ADDR[Public v5 address]
    RECIP --> ADDR
    KEM --> ADDR
```

The wallet root yields four 32-byte subkeys using the SHA-256 counter expander with domain `wallet-hkdf` and labels `spend`, `view`, `enc` and `derive`. The spend key stays in the full wallet. An incoming viewing key contains the view key, encryption seed and diversifier key. A full viewing key adds metadata for supported spentness checks. Neither viewing key can authorize a spend or issue a payment address.

### 4.2 Address encoding

The public codec accepts **v5 only**, with `CRYPTO_SUITE_ETA` (7) and full V8 authorization. The payload is 1,663 bytes in this order.

| Field | Bytes | Encoding |
| --- | ---: | --- |
| Version | 1 | 5 |
| Crypto suite | 2 | 7, little-endian |
| Diversifier index | 4 | Unsigned, little-endian |
| `pk_recipient` | 32 | Four canonical field words |
| `pk_auth` | 32 | First four authorization words |
| `pk_auth_extension` | 24 | Final three authorization words |
| `pk_enc` | 1,568 | ML-KEM-1024 public key |

The lowercase Bech32m encoding uses HRP `shca` and has exactly 2,672 characters including the separator and checksum. The decoder checks the entire string, version, suite, field encodings and ML-KEM key. The recipient and the four-word authorization prefix must each be nonzero. Older addresses cannot be upgraded by changing their prefix or padding their authorization data.

### 4.3 Wallet crate implementation

The v0.12.3 wallet keeps one native inventory in the Rust store. The CLI
and walletd share exact decimal JSON projections for amounts, note
commitments and attempt status. The desktop keeps legacy spending separate
and compares the wallet's native genesis and tip against the selected node
before labeling a balance current. The local attempt ID, creation time,
acknowledged transaction ID and canonical inclusion are distinct facts.

The v0.12.3 native node's opt-in `--wallet-rpc` selects the existing
public-submit policy with a loopback-only listener and no CORS. The local
read budget is sized for catch-up. Submission quotas and proof admission
remain bounded. Safe stays the default. There is no dynamic policy switch.

The `private-spend send` command keeps one exclusive writer from unlock
through acknowledgement and any requested inclusion wait. It checks
discovery and network readiness before opening, selects ordinary HGN from
the shared reservation-aware inventory and proves against one reference.
A second sync precedes retention. Branch and expiry checks still apply to
that original reference. The existing exposure transition precedes the
only mutating RPC. Discovery, acknowledgement and canonical inclusion are
separate observations. The wallet never retries the payment automatically.

The encrypted V22 envelope leaves the positional V20/V21 payload intact.
It records optional attempt times by matching ID, the original creation
block for new keys, and a bounded interval to try during recovery. The
persisted birthday grants no scan shortcut on restore or reopen. A fresh
creation handle can enter an exclusive first scan that omits historical
key trials. The encrypted store remains at genesis until the linked
history reaches the exact observed height and hash. Interruption leaves
the genesis snapshot intact. A replacement branch discards the skipped
prefix and restarts ownership checks. A regular handle always checks
ownership, including after rollback or reopening. All
blocks still pass through the same authenticated mirror, proof verification,
commitment, nullifier and reward logic. Recovery trials never change the
issuance cursor until an owned note passes verification. Explicit range
registration reserves every requested address. On a second restore,
trial indices below the saved cursor stay in the historical registry.
The remaining trial suffix is combined with the new search window.
Only indices in these bounded intervals are added.

A full wallet can opt in to one ordinary transfer recipient from its solo
payout schedule. Matching requires the entire address at index zero of the
child derived from the pinned chain and the chosen absolute schedule height.
The historical scan uses the stored block references, verified source actions
and exact canonical leaf positions. The creation height belongs to the
inclusion block. The selected child supplies the spending key and nullifier.
The encrypted V23 envelope retains the V22 metadata and records the schedule
chain, height and child note positions. The recorded selection survives
rollback, while the canonical position list follows the wallet journal.
Old wallet encodings and reward selection are unchanged. Saving a verified
snapshot preserves the full store and requires a fresh destination.

The repository now contains a `wallet` crate that wires these ideas into code:

* The encrypted PrivateSpend journal preserves the five historical status encodings. New byte handoffs and detached receipts record exposure. The app displays these as `SubmissionUncertain` and they are ineligible for historical Safe-refusal recovery. An explicitly attested expired legacy refusal can become permanently non-exportable under the same canonical and reservation checks as an abandoned candidate. A later detached receipt permanently holds retired inputs, even past another expiry. These journal markers require the V22 envelope or V23 for a scheduled wallet. The app displays retired records as `Abandoned`. Uncertainty alone never authorizes release.
* `wallet/src/private_spend_journal.rs` retains expired local candidates when the owner explicitly abandons them. The first such transition writes V21 so older readers reject the new journal state. Wallets without abandonment or V22 metadata stay V20. An abandoned record can never be exported or submitted again. Its input reservation becomes active whenever the canonical tip is unknown or rolls back into or below the original reference window. A later attempt using those inputs must pass the live exclusivity check again before export or submission. The original action, its identifier and any subsequent receipt remain available for reconciliation.
* `wallet/src/keys.rs` keeps the established key domains byte-for-byte, including `hegemon.wallet.spend-nullifier-key.v3`, `hegemon.wallet.view-nullifier-key.v3` and `hegemon.wallet.recipient-key.v3`. These immutable names identify inputs to the framed BLAKE2b-384 derivation, which takes the leading 32 bytes for each key. Changing a label changes derived material for the same root. The public address version is independent of those names.
* `DerivedKeys::address(index)` delegates to `poseidon2_v8_address`. Ordinary single-key addresses combine the indexed recipient words and deterministic ML-KEM key with the complete authorization digest from the spend key.
* `wallet/src/address.rs` validates the public `ShieldedAddress` separately from `RecoveredRecipient`, which preserves encrypted historical note metadata. Only a recipient passing the full current validation can be exposed as an address. Decryption by itself cannot supply missing authorization words.
* `WalletStore::primary_address` uses the registered index zero. A writable full wallet records each additional private-spend index and advances its allocation cursor before returning the address. A failed write restores the previous registry and cursor. Watch-only status has no usable `primaryAddress` and must disable receiving and mining address selection.
* Private predicate threshold notes reuse the hidden `pk_auth` note slot as a policy commitment key derived from the private `policy_root`, threshold, and policy commitment randomness. The Rust note API exposes `PredicateThresholdPolicyOpening` and `PredicateThresholdSpendWitness` so witness-selected policy data must match the consumed note opening before authorization can continue. This is intentionally not an address or action-layer field: public signer sets, public m/n values, approval counts, approval nullifiers, and public authorization payloads remain out of the transaction surface. The future predicate satisfaction circuit or DSL must prove the threshold policy itself against this already-bound private opening.
* `wallet/src/multisig.rs` adds the wallet-side data model for stateful private accumulator multisig on the current proven SmallWood scope. Account creation stores the hidden threshold, hidden signer count, up to six hidden five-limb signer tags derived by the transaction circuit from each signer spend key, the `smallwood_policy_root_bytes(threshold, signer_count, padded_policy_signer_tags)` root, and policy commitment randomness inside the encrypted wallet; unsupported signer counts, zero thresholds, thresholds above signer count, duplicate tags, noncanonical tags, and active first-limb tag collisions fail closed. The circuit relation is fixed-size: active tags are sorted and padded to six private witness slots, and inactive slots are constrained to zero. Walletd exposes signer-tag limbs as fixed-width hex strings at the JSON boundary, while accepting legacy numeric limbs, so JavaScript clients cannot silently corrupt 64-bit policy material. `wallet/src/tx_builder.rs` exposes proof-backed value-lock, setup, approval, and final transaction builders for that shape. Value lock consumes a normal spendable native source note, pays an explicit fee, and creates a value note whose hidden `pk_auth` is derived from `(policy_root, final_intent_digest)`; the encrypted wallet stores the exact final plan beside that private opening so restarts do not strand locked value. Setup consumes a normal spendable native funding note, pays an explicit fee, creates the initial zero-value accumulator/control note for the same final intent digest, and returns native change when it fits the two-output transaction shape; approval consumes the current accumulator note plus a signer capability/value note, proves the signer note’s spend-derived tag is one active hidden policy tag, flips that hidden approved-slot bit, and creates the next accumulator note; final consumes only the value-locked note plus a threshold accumulator note for the same digest. Accumulator/control and value-lock note openings are stored locally because ordinary note decryption cannot recover arbitrary SmallWood `pk_auth` keys. Separate signer wallets exchange the private account descriptor and required local openings off-chain through explicit private import/export APIs; those payloads are not transaction fields. Sync reconciles such notes only against exact chain commitments already in the verified wallet commitment list and only when the stored opening recomputes that exact commitment. The older host opaque approval/final package APIs remain fail-closed. Public signer sets, thresholds, signer counts, signatures, policy roots, approval counts, approved slots, approval nullifiers, and authorization artifacts remain out of the transaction surface.
* `wallet/src/notes.rs` handles ML-KEM encapsulation plus ChaCha20-Poly1305 AEAD wrapping for both the note payload and memo. The shared secret is expanded with a domain-separated label (`wallet-aead`) plus the crypto suite so note payloads and memos use independent nonces/keys under `note-aead` and `memo-aead`, and suite-confusion fails authentication. Local note scanning checks the exact ciphertext version and suite. Historical ciphertext support does not enable an older public address or change consensus admission. The crypto, chain, and DA note-ciphertext parsers exact-consume their byte streams, reject unsupported wallet ciphertext versions, reject truncated payloads without panicking, reject nonzero fixed-container padding, reject noncanonical compact KEM lengths, and reject trailing bytes; that wire grammar is represented in Lean and checked against the production parsers with generated vectors. Lean now also proves that any byte-bounded accepted chain ciphertext projects to fixed DA bytes that reparse with the same public summary and carries the public ciphertext-hash binding as an explicit predicate over those DA bytes. The wallet decrypt admission order is represented in Lean as well: version, crypto-suite, and diversifier mismatches reject before crypto; accepted decrypt plus projected DA hash binding is packaged with production-profile facts for 32-byte KEM randomness, 32-byte AEAD keys, 12-byte AEAD nonces, 7-byte metadata AAD, distinct payload labels, and explicit residual assumptions for ML-KEM IND-CCA security, AEAD ciphertext security, wallet KDF domain separation, and encryption RNG freshness. Wrong-recipient/wrong-key, direct crypto AAD tampering, note/memo payload-label separation, and malleated KEM/note/memo payload behavior are regression-tested against production and modeled as explicit crypto-authentication assumptions rather than in-repo proofs of ML-KEM or AEAD security.
* `wallet/src/tx_builder.rs` exposes the transfer and burn output-batch count helpers used by native, stablecoin, burn, and consolidation planning. `Hegemon.Privacy.WalletOutputBatch` proves the accepted output count and primary-address change-output diversifier policy are determined by public shape, ignore private witness and wallet-local metadata seeds, and stay within the two-output public bound; generated vectors check those helpers and the shared production `change_output_address` helper without adding padding, dummy outputs, or hot-path proof work. Wallet-generated change outputs now use that cursor-independent primary-address helper instead of reserving cursor-derived internal addresses, so address-cursor advancement is not copied into newly built change ciphertext public summaries.
* `walletd/` is a sidecar daemon that opens a wallet store and exposes a versioned newline-delimited JSON protocol over stdin/stdout so GUI clients (like `hegemon-app`) can drive sync, send, and disclosure workflows without re-implementing cryptography. The protocol includes capability discovery plus structured error codes, and `walletd` enforces an exclusive lock file alongside the store to prevent concurrent access. For v0.9 strict operation, `walletd` defaults to self-contained unsigned submission (full proof/ciphertext bytes in the transfer extrinsic) so transactions remain portable across miners; DA/proof sidecar staging is opt-in (`HEGEMON_WALLET_DA_SIDECAR=1` / `HEGEMON_WALLET_PROOF_SIDECAR=1`) for deployments that explicitly coordinate sidecar availability.
* `wallet/src/viewing.rs` derives a `NoteScanKey` from the incoming viewing key, ciphertext identity and index. The result supports decryption only. It cannot be encoded as a destination. Viewing-key exports remain sensitive.
* `wallet/src/bin/wallet.rs` ships a CLI with the following flow:
  * `wallet generate --count N` exports a root secret, viewing keys and derived v5 addresses. Treat the entire export as secret.
  * The offline `wallet address` helper derives a v5 string without updating a store. Before publishing an additional destination, use `private-spend --wallet PATH bootstrap-address --index N` to register it in the intended full wallet, then back up that wallet. Keep secrets out of command-line arguments.
  * `wallet tx-craft ...` reads JSON inputs/recipients, creates redacted `TransactionWitness` JSON (omits `sk_spend`), and emits ML-KEM note ciphertexts for the recipients.
  * `wallet scan --ivk <path> --ledger <path>` decrypts ledger ciphertexts with an incoming viewing key and returns per-asset balances plus recovered note summaries.
  * `wallet node-sync`, `wallet node-daemon`, and `wallet node-send` are the live native node RPC flows; one-shot commands accept the native node's plaintext `http://` JSON-RPC endpoint while daemon/subscription mode still requires plaintext `ws://`. `wallet node-send` wraps the proof-backed shielded transfer in a kernel action and submits it through `hegemon_submitAction`.

Integration tests in `wallet/tests/cli.rs` exercise those CLI flows, so anyone can watch address derivation, note encryption, and viewing-key-based balance recovery stay compatible with the proving system.

Long-lived wallets rely on the native node JSON-RPC client (`wallet/src/node_rpc.rs`) and async sync engine (`wallet/src/async_sync.rs`) rather than ad-hoc scripts. One-shot status/sync/send flows can use plaintext HTTP or WebSocket RPC; subscription-backed daemon mode still needs plaintext WebSocket. The wallet rejects `https://` and `wss://` endpoints in the PQ-only release build; remote access belongs behind an external PQ-safe transport or host control plane. `AsyncWalletSyncEngine` pages through commitments/ciphertexts/nullifiers plus the latest block height, storing commitments inside the encrypted `WalletStore` so daemons can resume after crashes. The runbook in [runbooks/miner_wallet_quickstart.md](runbooks/miner_wallet_quickstart.md) walks through starting those daemons against two nodes.

Consolidation workflows retain sidecar-aware codecs for controlled historical experiments, but default to inline ciphertext and proof submission (`HEGEMON_WALLET_CONSOLIDATION_DA_SIDECAR=0`). Active native V2 rejects sidecar transfer actions, so setting either consolidation sidecar toggle is not a production route. Throughput remains bounded by the explicit per-round transaction/byte caps (`HEGEMON_WALLET_CONSOLIDATION_MAX_TXS_PER_BATCH`, `HEGEMON_WALLET_CONSOLIDATION_MAX_BATCH_BYTES`).

Ciphertext availability is policy-dependent: ciphertext bytes may be served from on-chain storage (inline) or from sidecar/DA stores. In the sidecar path, an external ciphertext stream can contain gaps (retention) or non-canonical ciphertexts (forks). Wallet sync therefore treats decrypted notes as valid only when their commitment can be found in the locally-synced commitment list; otherwise the note is skipped and sync continues. The native canonical wallet archive is stricter: `hegemon_walletCiphertexts` rejects gapped archive rows and archive indices at or above `leaf_count` before reporting observer-visible ciphertext metadata. The Lean archive boundary now proves accepted archive publication rows are contiguous from index `0` and every row is strictly below `leaf_count`, with generated vectors covering an accepted prefix below `leaf_count`, gaps, and leaf-count overruns. Nodes should report `walletNotes.next_index` as the maximum ciphertext index they can serve (which may exceed `leaf_count` for external sidecar streams), while `leaf_count` remains the canonical commitment tree size.

Third-party chain dashboards are no longer supported operator interfaces. Use the native JSON-RPC compatibility methods, walletd, Electron, and the runbook scripts for inspection and submission.

---

### 4.4 Retired disclosure proof boundary

The release wallet and walletd do not link a disclosure proof backend. They retain encrypted outgoing note-opening records for local accounting and allow those records to be listed or purged, but `payment-proof create|verify` and `disclosure.create|verify` fail closed and walletd advertises `capabilities.disclosure = false`. A future targeted payment-proof feature requires a separately reviewed proof implementation before the capability can be re-enabled.

## 5. Privacy & “store now, decrypt later”

Because we’re using only PQ primitives, the main “store-now-decrypt-later” concern is Shor-style compromise of legacy public-key assumptions, which this design removes:

* Hashes & symmetric: we dimension them (e.g. 256-bit hash output, 256-bit AEAD keys) conservatively so generic quantum search does not become the limiting factor. ([ISACA][4])
* Lattice schemes: we stick close to NIST’s strength categories for ML-KEM/ML-DSA. ([NIST][1])

Architecturally, we:

* Ensure that **address privacy** is not tied to any structure that might become classically invertible (no dlog; only KDFs).
* Use **one-time KEM keys** per transaction where helpful to add forward secrecy: sender can include ephemeral KEM pk in the ciphertext, so even compromise of recipient’s long-term `sk_enc` only reveals part of the past, not all.

The important property is that if a “Shor-class” machine appears, *nothing* trivially collapses, because there’s nothing ECC-based to break.

---

## 6. Upgradability & future-PQC break handling

We can hard-bake in lessons from the whole “quantum-recoverability” ZIP saga, but in a PQ setting:

1. **Versioned proofs & circuits**

   * Every transaction carries:

     * a circuit version ID,
     * a commitment to its statement in a version-agnostic way.
   * Recursion allows a new circuit to verify old proofs, so we can move from “Circuit v1” to “Circuit v2” without spinning up a new pool.
2. **Algorithm agility** for KEM/signatures:

   * Address versioning encodes a `crypto_suite` identifier for note encryption.
   * Any future KEM change requires a separately approved format and migration plan. The current v5 codec accepts only suite 7. Signatures follow their protocol version bindings.
3. **Escape hatch**:

   * If some PQ primitive looks shaky, nodes can:

     * stop accepting new TXs using that primitive,
     * require users to “upgrade notes” via a special circuit that proves correct transfer into a new algorithm set.

So you get compartmentalized upgrades through *versioning & recursion* rather than parallel pools.

Concrete modules reflect the active split. `state/merkle` maintains the append-only commitment tree, each shielded action carries its canonical native SmallWood `tx_leaf`, and consensus verifies the ordered leaves directly. `circuits/block-recursion` is retained for historical decoding and verification only; new block construction does not depend on it, does not run a prove-ahead aggregate coordinator, and does not expose prepared-candidate artifact RPCs.

Consensus enforces version rollouts via `VersionSchedule`, a protocol-release structure that records which bindings are allowed at which heights. ZIP-style `VersionProposal`s (see `governance/VERSIONING.md`) specify activation heights, optional retirement heights, and any special upgrade circuits required to migrate notes from a deprecated primitive to a fresh one. The PoW network consults the schedule before accepting a block, so solo miners and pools can mix v1 and v2 proofs during a rollout without coordination beyond rebasing on the canonical chain. When an emergency primitive swap is required, operators follow the runbook in `runbooks/emergency_version_swap.md` to publish an activation proposal, enable the upgrade circuit, and shepherd users through note migrations before the retirement height lands; pools can track adoption by computing per-block version counts from transaction bindings.

---

## 7. What we explicitly **prune** from legacy shielded stacks

If we’re being ruthless:

1. **No transparent pool**

   * Every coin is shielded from genesis.
   * If you want transparency, you can reveal with a “view key” or build a public accounting layer on top, but the base protocol doesn’t do cleartext UTXOs.

2. **No multiple curve zoo**

   * No BN254, BLS12-381, Jubjub, Pallas, Vesta, etc.
   * All “algebra” is just over:

     * One STARK field for proofs,
     * Integer fields for value arithmetic,
     * Hash permutations for commitments.

3. **No trusted setups, no separate SNARK generations**

   * One transparent STARK family from day one.
   * Migration handled via recursion and circuit versions, not by creating new parallel pools.

4. **No ECC-based in-circuit commitments**

   * No Pedersen, no Sinsemilla.
   * Only hash-based commitments and Merkle proofs.

5. **Simplified key hierarchy**

   * One main shielded address type, with a clean, hash/KEM-based derivation for spend/view/enc keys.
   * No proliferation of key types and curves.

[1]: https://csrc.nist.gov/projects/post-quantum-cryptography
[2]: https://www.c-sharpcorner.com/article/zk-snarks-vs-zk-starks/
[3]: https://cloudsecurityalliance.org/artifacts/post-quantum-cryptography-and-zero-knowledge-proofs/
[4]: https://www.isaca.org/resources/isaca-journal/issues/2020/volume-2/quantum-computing-and-post-quantum-cryptography

## 6. Monorepo structure, docs, and benchmarking

Implementation now follows an explicit monorepo layout so each subsystem’s tests, docs, and benchmarks stay synchronized:

- `crypto/` – Rust crate `synthetic-crypto` that implements ML-DSA/SLH-DSA signatures, ML-KEM, and the SHA-256/BLAKE3/Poseidon-style hashing used throughout this design. Changes here must update `docs/API_REFERENCE.md#crypto` plus the guardrails in `docs/THREAT_MODEL.md` that spell out the PQ security margins (≥128-bit post-Grover strength for all primitives).
- `circuits/transaction` and `circuits/block` contain the transaction proof system plus historical block-proof wrappers. The production benchmark is `compressed_level5_radix2_roundtrip_benchmark` in `transaction-circuit`; it constructs, proves, parses, and verifies the exact 64- and 128-lane SmallWood candidates in release mode and reports proof size plus elapsed proving and verification time. Section 2 must be updated in lockstep with those outputs.
- `consensus/` and `consensus/bench` – the Rust node logic enforces version bindings and PQ signatures for the protocol surfaces that require them, while active native V2 mining remains identity-free. The Go `netbench` simulator replays synthetic payloads sized to ML-DSA signatures plus STARK proofs; its output feeds the threat model’s DoS budgets because it reports achieved messages/second under PQ payload sizes.
- `wallet/` and `wallet/bench` – the CLI plus a Rust benchmark that derives keys, encrypts/decrypts notes, and computes nullifiers using the same derivations in §3–4. This ensures wallet UX changes keep Grover-aware 256-bit symmetric margins.
- `docs/` – authoritative contributor docs, threat models, and API references. The new files explicitly call out which paragraphs inside this DESIGN and `METHODS.md` must change together. Any interface change now requires edits in all three locations (code, DESIGN, docs) before CI will pass.

Continuous integration (see `.github/workflows/ci.yml`) mirrors this structure. Jobs cover:

1. Rust linting/tests across the workspace (crypto, circuits, consensus, wallet, state, protocol).
2. Targeted crypto tests to ensure ML-DSA/ML-KEM fixtures stay deterministic.
3. Circuit proof checks plus the release-mode SmallWood 64/128 candidate benchmark when proof geometry changes.
4. Wallet CLI/integration tests alongside the `wallet-bench` smoke test to exercise note encryption and nullifier derivations.
5. Go-based network simulator tests (`consensus/bench`) to keep PQ throughput budgets measurable.
6. A non-blocking `benchmarks` job that executes all smoke benchmarks and posts their JSON output in the build log for regression tracking.

These scaffolds exist to keep the design’s PQ security assumptions observable. Any change that alters signature sizes, hash widths, or witness semantics must update:

1. The relevant crate README (`crypto/README.md`, `circuits/README.md`, `consensus/README.md`, `wallet/README.md`).
2. The API entry in `docs/API_REFERENCE.md` and the guardrails in `docs/THREAT_MODEL.md`.
3. This section of DESIGN.md plus the operational instructions in `METHODS.md` so reviewers can verify code and documentation move together.

## 8. Security assurance program

- **Cryptanalysis & audits** – `docs/SECURITY_REVIEWS.md` defines how we commission lattice/hash reviews and third-party audits. Design-impacting findings must be mirrored in the sections above plus `METHODS.md`, and every mitigation PR links back to the finding ID logged there.
- **Formal verification** – TLA+ specs under `circuits/formal/` (transaction balance) and `consensus/spec/formal/` (PoW fork choice/finality), Lean kernels under `formal/lean`, and `config/formal-security-claims.json` are part of the release checklist. Any modification to witness layouts, balance tags, bridge message semantics, proof-artifact byte grammar, native codec/RPC/sync admission, supply-digest chain replay, or consensus phases must update the corresponding spec/vector/claim file and README.
- **Historical SmallWood statement, exact constraint map, wrapper, and accepted-block composition** - The retained V4 public statement is a 78-field verifier vector with version binding. Its V2/V3/V4 wrapper, exact-map, 16-mask, Poseidon, mutation, and conditional supply-composition evidence remains useful for regression and negative testing, but no V4 format is production-authorized. The later 893-byte V6/HGF6 statements, 128-limb projections, 79-call schedules, and SWV6 envelopes are also rejected historical fixtures and cannot name the successor. Fresh `HX448C02` instead uses a distinct 869-byte grammar with 125 scalar limbs and 109 M4 words, preserves the three live stablecoin authorities at 48 bytes, and explicitly rejects retired `HX448C01`. Its source-level M4 graph now emits the local non-hash, hash-link, and state-equality/lifecycle constraints, while four manifest/consensus authority predicates and aggregate scalar-to-M4 execution remain absent. The selected standard hash program and proof backend must be frozen before a fresh statement, action, rules, and envelope identity is allocated. Deployed PCS/IOP/Fiat--Shamir soundness, complete zero knowledge, composed QROM security, conventional-hash instantiation loss, and full compiler/native-node refinement remain explicit release blockers.
- **Continuous adversarial testing** – The `security-adversarial` CI job installs the pinned Lean toolchain manager before running the mandatory SmallWood Lean-vector conformance campaign, property-based tests for transaction validation, network handshakes, wallet address encoding, and the root-level adversarial flow in `tests/security_pipeline.rs`. `scripts/run_proving_redteam.sh` adds the Elan binary directory to `PATH` and fails before any campaign if `lake` is unavailable. Operators follow `runbooks/security_testing.md` when the job fails, capturing artifacts for auditors before re-running.

Together these loops ensure PQ parameter choices, circuit semantics, and miner logic stay observable and auditable as the system evolves.

## 9. Historical independent-proof runtime topology (not authorized)

The retained runtime was designed so new native blocks could carry an ordered chain of independently verified SmallWood transaction proofs. That same-byte transport invariant is still required for any successor, but the old V4/Poseidon proof family and every V6/HGF6 identity are not production authority. A cache may avoid repeated local work only after verification; it can never authorize an action or replace the proof.

The target transport invariants are:

- every shielded action carries one canonical native `tx_leaf`;
- new blocks carry no `proven_batch`, `block_artifact`, receipt root, commitment proof, or candidate action;
- candidate-artifact RPC submission fails closed;
- inline self-contained proof carriage is required;
- historical blocks with exactly one recursive artifact use the compatibility verifier;
- recursive proof kinds are absent from the active generic verifier registry.

This topology avoids the fixed historical recursive-block surcharge and aggregate proving delay. It does not activate shielded transfers, remove historical codecs, or reset chain history. Successor activation requires a coordinated fresh-identity protocol release and remains prohibited until every proof and security gate passes.

Known block-body locator admission resolves canonical membership and nonwinning stored branches from compact verified indexes plus an authenticated compact noncanonical fork summary. Repeated tiny locators therefore cannot make the Tokio protocol loop load or deserialize a maximum-size action body; only a plausible winning stored branch enters the bounded fair blocking import job, which still exact-compares the full persisted body before promotion or sync credit. A winning multi-block sync prefix is split at its last locally canonical ancestor and fully replayed before atomic publication; it does not need unsafe pre-persistence merely to make intermediate parent lookups succeed.

## 10. Historical V5 and rejected V6/Epsilon boundaries

The rejected SmallWood V5 experiment reserved `VersionBinding { circuit: 5, crypto: 4 }` and shielded action 7 without adding either to an active version schedule, proof-backend mapper, kernel manifest, wallet route, or native action router. It remains dormant historical evidence. V4/Gamma is also legacy/research-only rather than a production default. No V5/Delta or V4 byte string can be reinterpreted under a fresh successor identity.

The historical V5 candidate wire used an 80-byte `SWV5` header, 672 statement bytes, and one nonempty proof. Its 78-word public vector plus 48-byte balance tag and its caps remain parser fixtures only; they are not V6 grammar, byte measurements, or authorization.

The executable BLAKE2b-384 port is retained only as a negative architecture measurement and partial semantic oracle. Its 77-call schedule covers the old padded input/output metadata, 64 Merkle parents, balance, intent, stablecoin, and private-authorization surface but omits hashing the two full 2,147-byte ciphertext slots. Even that partial Boolean trace requires 164 compression blocks, 16,322,454 scalar constraints/witness bits, and 255,100 packed-64 rows before non-hash transaction logic. BLAKE2b-384 also supplies only the exact 128-bit generic quantum collision exponent with no composition margin, while the six-word digest slots cannot represent a wider output. It must not be routed into any production proof identity.

The V5 work established a useful transport invariant: an inline proof must absorb its complete identity, route, network, lengths, relation binding, and statement, and wallet-to-reorg carriage must preserve it byte-for-byte. Sidecars, aggregates, receipts, cached acceptance, and historical transaction-leaf substitutions remain invalid as authority. Any fresh successor inherits the invariant but not the V5 or V6 grammar.

The V5 boundary remains deliberately dormant. Its BLAKE2b-384 semantic scaffold is excluded from the current identity: the measured 255,100 packed hash rows are incompatible with the compact target, 384 bits leave no generic quantum-collision composition margin, and the partial schedule did not hash the full ciphertext slots.

Historical rejected V6/Epsilon descriptor evidence reserved `circuit = 6`, `suite = 5`, `family = 1`, `action = 8`, `backend = 2`, `profile = 2`, and `domain_set = 1`. Its `HGF6ST01` statement was grammar version 1 and exactly 893 bytes; three required zero bytes extended it to 896 bytes and 128 consecutive little-endian seven-byte limbs. `HGR6RM01` described two inputs, two outputs, all 16 activity masks, stablecoin, every authorization mode, 79 SHAKE256-448 invocations, and 124 Keccak-f[1600] permutations, including two fixed-width ciphertext hashes. Those are historical descriptor facts, not an active target. `HGF6ST01`, `HGF6ST02`, `HGF6HR02`, `HGR6RM02`, and `HGV6PB02` may never be reinterpreted for the fresh `HX448C02` diagnostic or any future production relation; retired `HX448C01` also may not be reused. A successor requires an entirely fresh identity after compiled evidence selects it.

The rejected `SWV6` parser fixture uses a 74-byte header, followed by the 893-byte statement, with proof offset 967. Its 512 KiB ceiling is a provisional parser-safety bound, not a measured cap or successor wire. No qualifying proof exists, `verified_max_proof_bytes` remains zero, and historical 87--118 KB SmallWood measurements plus the 1,344,828-byte M4 artifact are nonqualifying. The retained legacy radix-2 SmallWood engine profile also has an independently reproduced complete-ZK witness leak, while the current systematic BaseFold successor sketch exposes raw relation coordinates and is not zero knowledge. A qualifying backend needs a source-faithful masking construction, complete whole-view simulator including abort and Fiat--Shamir behavior, exact compiled relation, extraction, composed PCS/IOP/Fiat--Shamir/hash/grinding/union accounting above 128 post-quantum bits, deployed query/hash-loss bounds, formal and Rust-verifier refinement, retained mutation/restart/fresh-node artifacts, measured proof bytes, and a fresh source-bound release manifest. All capabilities and every HGF6/SWV6 route remain false until then.

### HGV8RP03 semantic adequacy boundary

The executable HGV8RP03 program and the transaction specification are separate objects. The
independent specification in `Poseidon2V8SemanticSpecification.lean` fixes the 120-word public
statement, the 721-word typed witness, two inputs, two outputs, all sixteen activity masks, all
three authorization modes, note commitments, nullifiers, the depth-32 Merkle path, action intent,
four balance slots, and the stablecoin transition. It also names the two public admission
conjuncts that are not arbitrary private packed-witness coordinates: the authenticated consensus
stablecoin context and each active output's exact 2,147 ciphertext bytes committed with
BLAKE2b-384.

`Poseidon2V8SemanticAdequacy.lean` states the universal source-level theorem over every canonical
public statement and every 43,904-word packed assignment accepted by the pinned program. Its
receipt cannot choose the semantic predicate. Instead it must supply an exact decoder and prove
five named obligations: canonical public structure, canonical witness shape, cryptographic links,
per-asset balance, and stablecoin transition. From those obligations Lean derives acceptance
soundness, invalid-opening rejection, typed-lowering completeness, and composition with consensus
context and ciphertext admission. The Rust receipt replays honest typed lowering through the
program-derived adapter and the existing exhaustive fixtures. The semantic target uses fixed
primitive symbols rather than receipt-selected functions, while separately recording that exact
source refinement for those symbols remains absent. The executable receipt is regression
evidence, not Rust execution refinement or a completed bidirectional compiler receipt.

The isolated research theorem
`V8Smz9ExactSemanticEndpoint.admitted_packed_project_typed_exact_semantics` now proves
the complete unchanged `ExactV8RelationSemanticValid` for its actual total typed projection.
Its sole domain premise is exact public encoding, canonical public admission, and arbitrary
acceptance of the repaired generated packed program. It derives canonical witness structure,
all cryptographic links and authorization modes, integer balance, and disabled/mint/burn stable
transitions; it does not assume honest lowering. The full-action wrapper adds the actual
consensus-context and inline-ciphertext matches as explicit premises. See the
[semantic endpoint](docs/crypto/smz9-campaign/packed-semantic-endpoint.md) and
[Rust refinement obligations](docs/crypto/smz9-campaign/rust-source-refinement-obligations.md).

The source development also derives full packed acceptance and canonical
public-packed admission for `fullTypedSourceCandidate` from fixed typed validity,
covering all 20,605 CSR attempts and 64 nonlinear lanes. Neither direction
constructs the complete production refinement receipt: actual Rust
public/evaluator/decoder execution, primitive source execution, and
accepted-proof-byte extraction remain separate. The generated release
vector therefore still records `exact_primitive_interpretation_refinement_proved=false`,
`universal_accepted_witness_soundness_proved=false`, and `production_authority=false`.
Those unpromoted status fields are not evidence that the new forward theorem is absent.
V8 remains fail closed pending all independent security, implementation, review, and release gates.

The actual Rust program wrapper now collects ordered roots with an explicit
checked loop after complete node evaluation. This preserves returned values,
duplicates, order and existing errors; vector capacity, allocator scheduling
and OOM behavior are not part of the equivalence claim. Six focused tests,
including 510 exact differential cases against the test-only original iterator
chain, pass. The source change requires new extraction/refinement bindings;
old source-bound artifacts are not relabeled. Native root-loop refinement
remains open; see the [native refinement dossier](docs/crypto/smz9-campaign/native-scalar-refinement.md).

The isolated `V8Smz9SourceLifetimePrivacy` development now composes the modeled actual
source lifetime with a directly compiled witness-free public-policy simulator. It derives
all leaf/final/hidden transitions and the exact public erasure; no desired endpoint equality
or distance is assumed. Under the explicit universal adaptive-reprogramming assumption,
the analysis indices `q <= 2^65` and `r <= 2^21` give simulator distance at most `2^-167`
and a two-witness gap below `2^-128`. This is not a deployed resource policy, concrete
SHA-512 construction theorem, runtime refinement, or production P7 receipt. See the
[privacy endpoint](docs/crypto/smz9-campaign/privacy-endpoint-completion.md).

### RP06 native treasury candidate

The additive `HGV8RP06` source program keeps the V8 note and private approval-accumulator equations, while defining a permanent native value-note authorization as `H(AUTH_MODE_BIND, policy_nullifier_key, H(AUTH_VALUE_LOCK, policy_root, zero_digest))`. The shared descriptor/nullifier key identifies and tracks custody notes; the source relation still requires ledger-proven approvals from two distinct members of the hidden three-signer policy before a final spend. The final operation includes its exact source value nullifier, destination commitments, ciphertext commitments, amounts/fee surface and all 32 network bytes. Anchor, parent height and disabled stable state are checked for each proof and may advance while approvals are collected.

The wallet checks each proposed recipient and change ciphertext by re-encrypting
its reviewed opening to the full address with a retained private KEM seed. This
wallet validation does not change the RP06 statement, proof relation or public
carrier. V14 plans migrate without seed evidence and require recreation and fresh
review before new approval or final construction; retained preexisting attempts
remain recoverable only from their exact saved digest and material snapshot.
Legacy approval recovery binds the retained accumulator to the reviewed final
payment intent; final-spend recovery also requires the statement-derived payment
intent. Approval recovery restores the local signer key; both paths preserve
reserved nullifiers.

RP06 is a separate 128-word public grammar, action14/circuit9/crypto7/profile10/domain6 with `SMZB` proof bytes and an exact 1192-byte public preamble. Historical 120-word V8 grammar and proof authority remain separate. The source-only candidate and wallet setup/proving APIs do not install release authority. Genuine source-generated proofs and encrypted wallet recovery are finite development evidence; independent privacy/security, whole-node lifecycle, release authorization and live-chain evidence remain required.

The retained q58 private-spend component model includes twenty-two arithmetic-topology theorems and two q58 algebra modules with thirty-one and twenty-four audited declarations. The latter derive the exact 140-by-58 tail to 12-by-58 published plus 58-by-128 subset law, and five masks with 58 evaluations and 13,112 high coefficients, under ideal field randomness and their stated fixed-history/admissibility conditions. Same-prefix feedback and explicit abort outputs are retained. Actual Rust certificate/accepted-byte correspondence, complete transcript conditioning, sampler and oracle execution, full six-case semantics and outer ciphertext/nullifier privacy composition remain separate open obligations. These components do not grant release authority.

The checked `NativePrivateSpendQ58ChronologicalMasks.lean` composes an explicit bijection over 232,283 ideal field coordinates, recovering PIOP masks from the DECS response before the same-tail LVCS transport. Its 46-declaration strict audit contains only standard Lean logical axioms. It retains witness and PCS coins, arbitrary continuations, finite instrument kernels and explicit abort observations. Gamma is fixed context in this model. Removal of those private coordinates, actual commitment-dependent oracle chronology, source refinement and complete public-only simulation remain open. This modeled component grants no production authority.

## Release helper source policy

This branch permits zero executable release helpers; its approved download contents are the three native binaries and their existing checksum/manifest records. `config/release-launcher-policy.json` declares the permitted source files and digests. `scripts/check_release_launcher_policy.py` rejects changed or unlisted helpers, unsupported executable types, PowerShell startup, and execution-policy weakening in the bounded release producers. Builds, native manifest creation/verification, bundle assembly, and maintenance ZIP packaging call this guard before producing outputs. Existing native bundle checks still require exact file sets, formats, hashes, and source provenance. Markdown release notes are source documentation and are not downloadable helpers.

Review every helper or packaging-recipe change together with its allowlist and digest changes. The guard catches this launcher regression; it does not certify arbitrary shell semantics, dependencies, build hosts, or the whole supply chain. A changed allowlist is not human approval. Existing cryptographic and production authorization gates, final package inspection, and explicit release publication authorization remain required. Run `python3 -B scripts/check_release_launcher_policy.py`, `python3 -B scripts/test_check_release_launcher_policy.py`, and `python3 -B scripts/test_release_launcher_boundaries.py`; the suites also run through the existing `check-core.sh` base-test path. Actual Windows launcher behavior requires the Windows release CI checks.

## Optional Development asset recovery profile

The native Development route implements recovery for explicitly opted-in, pre-issuance non-native assets. The selected genesis descriptor separates holder authorization, immutable archive decryption and a rotating delegate action key; its maximum powers cannot expand. Holder and delegate routes use the same committed independent nullifier key and enforce current actor and recipient credentials, whole-asset freeze and the targeted-note freeze tree. Existing non-opted asset routes retain their identities. Production capability remains unauthorized; implementation and conditional argument evidence require exact source-bound qualification.

The fresh Development recovery wire (`HGARCV02`, version2) carries one spend proof and two output capsules. Each capsule is a strict `SMRC` collection of two `SMZR` proofs with separate compiled source identities, covering ChaCha20 bytes0..128 at counter1 and128..176 at counter3. Each graph binds all82 public words and repeats canonical full30-word opening, owner, shared-nullifier and archive-key checks. Compact22 encryption omits only fields deterministically reconstructed from the public context and committed owner equation. Agreement of independently extracted component openings relies on the retained note/archive/owner commitment binding assumptions.

Every component remains capped at2097152 bytes. The explicit capsule collection cap is4194320 bytes; full recovery action and JSON/base64 transport limits derive from the five-component grammar. The canonical pool charges five proof units, permits one recovery carrier per block and retains the global note positions/nullifiers and atomic registry/snapshot/reorg publication. Wallet journals reserve exact final inputs before proving, retain exact bytes before export and persist submission uncertainty before RPC.

Retained recovery bytes are immutable journal artifacts. `recovery.export` is an archival read and remains available after canonical consumption, reference expiry or orphaning, including after restart. It accepts only nonempty retained candidate/submission records whose exact framing, public words, nullifiers, chain and recorded reference identity match the journal. Proving, abandoned and mismatched records cannot be exported. Export neither changes reservations nor makes an old action eligible for inclusion: candidate retrieval and submission still require reservation exclusivity, a canonical reference within its height window and unspent inputs. Node admission independently checks current state and the actual proofs.

Ordinary holders and issuers can select exactly one `archive_provider` process or explicitly privileged local `archive_key`. The provider route does not supply S to the ordinary holder. The bounded private process protocol sends the original public descriptor/context and recoverable opening/shared-nullifier material; the provider returns a complete capsule. The wallet verifies both actual component proofs against that original request for each output before preparing the action. The archive worker uses its independently provisioned immutable archive secret S and receives no holder, issuer, administrator or delegate action secret. The privileged delegate route explicitly supplies local S for input recovery and inspection together with an independent current delegate action secret and credential; provider-assisted input decryption is not implemented. Archive knowledge alone supplies no action authority, which also depends on independently generated holder/action keys and current authorization controls.

The archive operator is a trusted custodian of recoverable plaintext and shared-nullifier material. It provisions an independent uniformly random32-byte S, authenticates its immutable commitment at genesis and protects the private key file, directory and backups. Separate custody requires an archive-operator security context and an authenticated, confidential deployment wrapper; walletd supplies a bounded local process protocol, not remote key provisioning, transport authentication or service availability. Key availability, independent honest setup entropy and custody remain explicit premises. A same-UID fixture shows which process loads S and supplies no hostile-process isolation from that UID. Normal cleanup kills/reaps the directly owned child and joins its reader; the outer process-group supervisor and any approved wrapper own abrupt-parent termination, descendants and remote jobs.

Source-bound finite Development fixtures have exercised the implemented paths. The cooperative fixture completed four genuine carriers with16 proof components: issuer mint through walletd using local S and issuer authority, ordinary holder preparation through `archive_provider` without S in that request, privileged delegate transfer using local S and its independent current action key without the input holder's spending secret, and governance-authorized delegate rotation. It also checked exact retained holder/delegate bytes after inclusion and sync, cold restart and fresh peer re-verification. Only the ordinary holder path demonstrates provider-only/no-S preparation; the same-UID coordinator knows the public disposable fixture S. The separate full native fixture completed46 proof components and checks current controls, both holder/delegate shared-nullifier orders, targeted/whole freezes, credential revocation, rotation, native fees, accounting, administrative root cycles, restart and actual-work reorgs. CLI build/focused host tests and both fixture receipts bind exact source/binary bytes and drained process guards. These are finite Development results, not production deployment or hostile-OS isolation.

The independently checked public cost readback accounts for complete retained carrier and component bytes, canonical recovery proof units/fees, source/binary bindings and aggregate guarded runtime for both fixtures. Generated costs include rejected or noncanonical candidates; canonical unit accounting is separate. These measurements establish finite fixture costs, not TPS, pure-prover attribution, live encrypted-network throughput or production capacity.

Geometry and same-execution authority are conditional source-bound arguments. Privacy qualification requires the actual witness-free operational simulator, successful reached-source witness production, every-repeat capsule recomputation, adaptive public proof/ciphertext requests, all error paths and the same persistent oracle history.

<!-- RECOVERY_FINAL_QUALIFICATION_BEGIN -->
The exact selected source instance is conditionally qualified by the actual123-module compile/kernel closure,986 enumerated root-body audits and recursive dependency/standard-axiom checks of the three original public roots and independent reviews of accepted-source geometry, original same-execution authority and the original actual witness-free adaptive lifetime simulator. The simulator endpoint includes bytes/errors and the same persistent prefix/future; it is not a witness-indistinguishability substitute. Original retained assumptions and the production boundary below remain in force.

Qualification pins: formal_receipt `b0d0fed95c998a42ede259110125d1f90e5ee34779d7f11dc12164015fe429b6`; source_manifest `c67bb797338eb3e718c5af05ca48a6a2be72ee733df8377d222ef7f2ac4dcef6`; geometry_review `b71b492b3223987672ddf05410adc2b894385b49a58957205c01e0793d3290b9`; authority_review `bd9ed04305062dcee3312b18bb5f34a0df0e95c3710aa888bdb001c9fece5e42`; privacy_review `9868b96c2dfa1d9f9b7a31bb4f377e6694540c14f877760ec231903e61b7219f`.
<!-- RECOVERY_FINAL_QUALIFICATION_END -->

 Local identities and witness indistinguishability do not establish that endpoint. The retained PR205, source/compiler/serialization/platform, canonical-field and honest-RNG interpretation, F1 recovery and efficient extraction, chosen-context primitive-game bounds, same physical shared-QRO execution, authenticated provider provenance and `ExternalAdaptiveReprogramming` assumptions remain explicit. This does not assert general Rust equivalence, unconditional backend security or production authority.



### v0.11 pre-mainnet release boundary

The prepared pre-mainnet release is `v0.11` (display version `0.11.0`);
mainnet is planned as `v1.00`. The versioned public network manifest and release
record live in `config/testnet/0.11/`. The public launcher pins that manifest,
uses a separate state path and defaults to syncing without mining. A pending
cutover record blocks this launcher only; it adds no blockchain expiry or
lifetime transaction quota. `hegemon-ovh` is the planned primary seed and
`hegemon-dev` a secondary after the separately authorized cutover. Preparing
source/CI/release files leaves the running v0.10.3 network unchanged. Preserve
its state and keep the existing single-key treasury; miners require only the
user-controlled public payout address. Stablecoins and merge mining stay
disabled. Retained formal/protocol receipts keep their original identities;
versioned final binaries require fresh artifact provenance and affected checks.
See [the operator guide](config/testnet/0.11/README.md) and
[release checklist](docs/releases/v0.11.md).

### Combined software candidate qualification

The timestamp/ASERT/mining/treasury candidate has a separate pending/frozen
source gate. It preserves the existing pre-mainnet identity, all 41 current SMZL
relation inputs and Cargo.lock; historical source/configuration and proof
receipts remain attributable to their original tuple. A complete exact source
inventory and reviewed delta bind the candidate, its independent scope review,
and source-owned fresh qualification commands. Final artifacts must execute
unchanged actual five-case proof/thirty-negative and isolated H0 checks plus
fresh timestamp, ASERT, rolling, treasury, current SMZL HTLC and recovery suites.
Passing technical software qualification grants no activation, deployment,
mainnet, production cryptographic or physical-ASIC authority. A pending source
preparation result cannot satisfy final artifact consumers.


### Combined timestamp and reward migration

Fresh mined work, direct announcements, missing canonical/noncanonical sync rows
and newly adopted stored tips enforce the existing inclusive 90,000-millisecond
future limit. The comparison uses the complete committed native timestamp. A
shared typed rejection permits the identical bytes to be admitted once timely;
it does not create a permanent invalid-hash cache. Startup, canonical duplicates
and deterministic historical replay remain independent of the current clock.
Historical authoring selects `max(now_ms, parent_ms + 1)` with checked addition
and pauses when no legal next timestamp exists. Bitcoin80 nTime remains fixed
before the v0.11.5 time-rolling activation. At
H28,860 the additive profile permits exact whole-second timestamps strictly
after the parent and at most 90 seconds beyond the admitting node clock.
Only its mining prehash normalizes timestamp to zero; the final Bitcoin80
header binds the submitted time. Historical prehashes, the original ASERT
anchor and treasury cadence remain unchanged. See
[bounded time rolling](docs/consensus/NTIME_ROLLING.md) for the exact contract.

An issued ASIC solution can become temporarily future-dated after local clock
rollback. The node retains only unexpired jobs matching the current tip; its
structured work pause names their exact IDs without issuing future work. The
adapter retains the same solution reservation, owner, payload, retry count and
original monotonic deadline. A pause cannot extend the 120-second job lifetime;
expiry, parent change and ordinary work withdrawal cancel retry eligibility.
This is software behavior and supplies no physical firmware qualification.

The combined profile fingerprint is
`ec304529f49e7ddc777e0ca78b189acec753d4fb18aafe15761e686ea3596b7f`.
Its exact source preimage binds the one-hour ASERT profile, 24-bit mining mask,
version commitment normalization, tagged native metadata framing, exact
60-block treasury entitlements and actual issued-note accounting. All three
consensus changes share a source-owned multiple-of-60 pre-mainnet height; that
production height is H18,660 in v0.11.4. The first production treasury batch is
H18,660..H18,719, with first payout H18,719 and first spend inclusion H18,839.
Disposable funded Development rehearsal separately
selects H120, first batch H120..H179 and first spend inclusion H299. A fresh
mainnet profile still requires explicit genesis/ASERT initialization and new
identity-bound qualification; it does not inherit this migration schedule.


Ordinary v0.11.4 release binaries carry the H18,660 pre-mainnet schedule. Upgrade lifecycle evidence
comes from explicitly identified rehearsal builds of the same frozen source,
whose Development activation remains H120 and whose features and executable hashes
are recorded separately. Exact production-chain H18,659/H18,660/H18,661 tests
exercise the configured transition independently of that process rehearsal. Each target still
executes final ordinary-binary proof verification and isolated H0 checks. A pinned
external public rehearsal transcript can supply source behavior evidence across
targets; it does not say its rehearsal executable ran on those targets.
