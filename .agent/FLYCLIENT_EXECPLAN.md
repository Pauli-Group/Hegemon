# Qualify FlyClient for the fresh public pre-mainnet

Maintain this living plan under `.agent/PLANS.md`. Work on `feature/nipopows`. The final deliverable is a pull request to `main`. Maintainers decide whether to merge it. Network operators own the public restart.

## Purpose and context

A wallet which knows the public genesis should be able to compare candidates from independent nodes and authenticate a buried header. FlyClient samples positions in the accumulated proof of work. It needs one history commitment on which both fork selection and membership operate. Shielded wallets still fetch and trial-decrypt note ciphertexts. The Development membership verifier described in `docs/nipopows.md` requires an independently authenticated tip. The intended public launch includes genesis-only verification.

## Progress

- [x] 2026-12-07. Confirmed the existing feature tip `9f654ab9`, released ASERT/ASIC baseline `36e4ded8` and remote `main` at `cbbfc27e`.
- [x] Reconciled `origin/main` into the feature branch. The 60 Stratum and 15 launcher tests passed. Twenty-six release-authority controls passed against their reviewed v0.11.2 postimages. The 11 historical v0.11.5 formatting controls passed at release source cb3db0ad. Applying either historical source qualification directly to this changed feature head would fail its intended byte pins.
- [x] Implemented hash-bound subtree summaries, native-work openings and offline header verification. Lean proves work conservation and position in the mathematical tree. The 16,384-header test verifies a 4,201-byte opening against real SHA256d headers.
- [x] Integrated the weighted commitment in a fresh, isolated Development profile with native ASERT, mining, peer admission, hash-pinned safe RPC and wallet verification. Reorganization and reopen tests pass. Compact records bind each stored header to its hash and frontier in the same transaction as block publication. A missing compact row can be reconstructed from its full record.
- [x] Rehearsed a native miner and an independently syncing node using loopback only. The wallet fetched identical 2,761-byte proofs over safe RPC and native encrypted P2P and verified height 3 under the independently obtained height-16 tip. Both transports rejected an unrelated trust anchor. A separate native test confirms the 60-block fork can outrank a 62-block fork under ASERT.
- [x] Proved the endpoint feasibility counterexample, exact run-work equivalence, conditional sampling bound and finite-attempt accounting. The independent formal check audits 18 theorem roots. It also regenerates eight exact interval vectors which the shipping Rust checker replays, including both ASERT clamps.
- [ ] Establish the skipped-interval retarget and sampling theorems for the deployed integer ASERT rules, including repeated candidate tips, and machine-check correspondence to the shipping verifier.
- [ ] Qualify public mining, import, replay, branch storage, bounded P2P/RPC export and genesis-only wallet synchronization on the same profile.
- [ ] Rehearse the release with independent nodes and wallet clients, then open the PR.

## Decision Log

2026-12-07. Preserve native 60-second spacing, one-hour half-life, compact targets, canonical whole-second timestamps, SHA256d miner interface and full-node fork choice. The formal target is a bound on additional bootstrap sampling error of at most 2⁻¹²⁸ under an explicit long-fork honest-work assumption. Deriving that assumption from raw mining power is a separate project. An unresolved proof keeps public activation pending.

## Plan of Work

`consensus-light-client/src/asert.rs` and `formal/asert/Hegemon/Consensus/Asert.lean` contain the integer retarget function and its executable model. Establish the work that can occur in a skipped interval before selecting a sampling distribution or pinning a public manifest. A Merkle mountain range is an ordered collection of complete binary trees over the header history. A work opening must authenticate a half-open interval in the sum of native block work and prove the sampled header committed to the prefix before it. The linear full-node work calculation is the comparison oracle.

Use one consensus profile and one proof grammar for the replacement. Carry the work tree through template construction, peer admission, side branches, durable indices and replay. Serve hash-pinned proofs over the native peer protocol and safe RPC. Feed verified headers into the wallet's existing sync engine and persist its verified chain identity and scan cursor. Produce a fresh, independently pinned public manifest and a separate data directory. Preserve public funding, current transaction policy and mining version/time rolling. Rehearse against isolated copies of the public launcher and release binaries.

## Validation and recovery

Run the pinned Lean toolchain in `formal/asert`, `cargo test --release --locked -p consensus-light-client --lib`, `cargo check --release --locked -p consensus-light-client --no-default-features`, relevant native, wallet and launcher tests, then the multi-node rehearsal. Exercise the shorter higher-work fork, rejection of invalid histories, restart, reorg, old-genesis isolation and histories exceeding 4,096 blocks. Record proof bytes, verifier time and serving cost. Each rehearsal uses its own temporary database and loopback peers.

## Surprises & Discoveries

The existing branch included released ASERT and timestamp-rolling changes absent from `main`. Historical release checkers bind specific source bytes, so their positive controls use the historical postimages. The released config and predecessor artifacts continue to have their original meaning.

A boundary check admits 4,034,118 work units across four blocks even though the native integer recurrence makes that sum impossible. Explicit timestamp runs prove exact work feasibility. Distinct drift of one second per height requires one run for each of 8,192 heights using this witness. Weighted membership has separate, logarithmic size.

Conditional accounting charges each passing coordinate to a distinct paid header and its own native work interval in a hash-binding model. Extending the honest-work premise from valid ASERT forks to paid headers on impossible histories would strengthen the security assumption. No such extension is authorized. A reduction relating these cases, bounds under adaptive challenge selection and implementation correspondence remain necessary for public bootstrap.

## Outcomes & Retrospective

Public activation and the ready pull request depend on the formal and end-to-end results above. During qualification the `flyclient_active` predicate selects only the pinned Development manifest. The wallet requires a trusted tip to report successful membership. The feature branch grants no deployment or merge authority.
