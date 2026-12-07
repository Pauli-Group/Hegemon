# Implement native NiPoPoW proofs

Historical superblock experiment. The current branch replaces it with the ASERT FlyClient development profile. See [the active implementation plan](FLYCLIENT_EXECPLAN.md).



## Purpose and context

On an isolated Development network, a full node can export a succinct proof of the ancestry of a mined block. A light client can verify this evidence offline. An interlink at level μ identifies the most recent ancestor whose PoW digest meets its own target divided by 2^μ. The canonical block metadata holds these links. Mining and import bind the links alongside the existing header MMR. Maintain this plan according to .agent/PLANS.md.

## Progress

- [x] 2026-12-06. Created feature/nipopows from v0.11.6 and built the native release baseline.
- [x] 2026-12-06. Implemented target-relative interlinks, bounded proof construction, independent verification, optimistic fixed-target scoring and exact ASERT comparison.
- [x] 2026-12-06. Integrated mining, import, hash-addressed storage, bounded read-only RPC and a keyless wallet CLI.
- [x] 2026-12-06. Verified both profiles through live mining and offline CLI checks, ran native and transport regressions, and built the Lean invariants.

## Surprises & Discoveries

Native metadata has a historical binary format with fixed offsets used by storage projections. A network-selected trailer preserves these offsets. The genesis ID is synthetic and must be pinned independently of header hashing. A negative test showed that an implicit fallback could substitute a different pinned genesis at a sparse edge. Every interlink table now commits an explicit terminal genesis entry. The same regression passes on both profiles.

## Decision Log

Use source-owned, isolated Development identities for an ASERT network and a fixed-target reference network. A constant target makes the standard superblock comparison directly testable. On ASERT, a trusted tip permits succinct inclusion verification. Exact-work fork comparison requires validating the intervening headers. The fixed-target prefix selector implements KMZ Algorithm 3. Its stronger goodness-aware adversarial variant and a sparse ASERT security theorem require separate qualification. The public activation schedule is a separate release decision.

The exporter uses the safe read policy on enabled manifests. It permits one job per node and at most 128 MiB of stored record decoding per request. An ordinary remote proof consumer can use the same fetch command as the operator.

## Plan of Work

Implement target-relative levels, interlink recurrence, bounded proof transport and a deterministic suffix and superchain selection in consensus-light-client. Store the openings by block hash through the ordinary native metadata path. An exporter follows these pointers from a pinned tip, including across forks. Expose the verifier independently of wallet secrets.

## Validation and recovery

From the repository root, run the consensus-light-client tests, native NiPoPoW integration tests and the release build. Compare branches, change a committed pointer, reopen the database and verify a proof offline. Run the corresponding Lean module for the recurrence. Development manifests can use separate temporary data directories. The branch can be tested repeatedly without touching deployed nodes.

    cargo test --release --locked -p consensus-light-client --lib
    cargo check --release --locked --no-default-features -p consensus-light-client --lib
    cargo test --release --locked -p hegemon-node --lib -- nipopow mining_payload header_mmr fork_choice bitcoin_asic timestamp_admission rpc_admission public_rpc stored_pow metadata_projection
    cargo test --release --locked -p hegemon-node --lib native::transport_tests::
    cargo test --release --locked -p hegemon-node --no-default-features --features development-candidate,combined-upgrade-rehearsal,asert-rehearsal,wallet/rpc-client,wallet/private-spend-dev-artifacts --lib -- native::asert_tests:: native::bitcoin_asic_tests:: native::timestamp_admission_tests::
    (cd formal/lean && lake build Hegemon.Consensus.NiPoPoW)

## Outcomes & Retrospective

The 78 light-client tests passed, including an independent scan of superblock levels and a re-mined header with a self-selected ASERT target. The selected native suite passed 48 cases and all 30 native transport tests passed. One retired bridge-witness case carries an existing ignore annotation. All 24 ASERT, ASIC and timestamp tests passed with the full CI rehearsal features, including the funded historical upgrade fixtures. The release node and wallet CLI built, as did the no-std library and the pinned Lean module.

Four fresh loopback nodes on independent 16- and 40-block forks exercised both RPC profiles. Offline checks accepted the intended memberships, rejected a different trusted tip and selected the heavier exact branch. The fixed-target sparse comparator picked the longer sampled fork. The ASERT comparator required exact histories for distinct untrusted tips.

One further run mined 512 blocks on each profile with m=24, k=12 and subject height 101. The ASERT succinct and exact files measured 204,681 and 571,200 bytes respectively. The fixed-target files measured 191,628 and 564,040 bytes. Proof sizes vary with the mined hashes.
