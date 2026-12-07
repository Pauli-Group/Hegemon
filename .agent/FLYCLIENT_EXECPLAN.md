# Qualify FlyClient for the fresh public pre-mainnet

Maintain this living plan under `.agent/PLANS.md`. Work on `feature/nipopows`. The final deliverable is a pull request to `main`. Maintainers decide whether to merge it. Network operators own the public restart.

## Purpose and context

A wallet which knows the public genesis should be able to compare candidates from independent nodes and authenticate a buried header. FlyClient samples positions in the accumulated proof of work. It needs one history commitment on which both fork selection and membership operate. Shielded wallets still fetch and trial-decrypt note ciphertexts. The current Development protocols described in `docs/nipopows.md` require an independent tip or linear history on ASERT. They are not the public launch profile.

## Progress

- [x] 2026-12-07. Confirmed the existing feature tip `9f654ab9`, released ASERT/ASIC baseline `36e4ded8` and remote `main` at `cbbfc27e`.
- [ ] Reconcile `main` into the feature branch and verify both sets of release and mining regressions.
- [ ] Implement a work-committing history tree and prove what its openings say about native work and position.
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

The existing branch includes released ASERT and timestamp-rolling changes absent from the current `main`. The feature branch must reconcile release qualification scripts as well as consensus code.

## Outcomes & Retrospective

Public activation and the pull request depend on the formal and end-to-end results above.
