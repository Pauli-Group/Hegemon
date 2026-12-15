# Keep historical synchronization moving through large blocks

Maintain this living plan according to `.agent/PLANS.md`. Base commit is v0.11.7, `9272de64c7b8350939c047e7db6cd35633aeba38`.

## Purpose / Big Picture

An ordinary relay downloading pre-mainnet history should get several verified blocks per requested page even when some contain multiple private spends. A page is the contiguous beginning of the requested height range. Operators should be able to distinguish the current synchronization target from a higher tip recently announced by other peers.

## Progress

- [x] 2026-12-15 12:13 UTC. Traced historical response packing, target admission and status in the published source and compared against canonical sizes.
- [x] 2026-12-15 12:19 UTC. Reproduced the old sender failure and exercised the patched formatter, wire decoder, import and restart.
- [x] 2026-12-15 12:28 UTC. Tested both ways an identical hint can renew a silent request, including arrival before the timer tick. Kept the ordinary recovery cursor retry.
- [x] 2026-12-15 12:29 UTC. Completed 200 release-mode regressions, a node build and six isolated two-process tests.

## Surprises & Discoveries

At 10,748 and 10,751 the public actions alone occupy 359,502 bytes each. The two intervening blocks have 4,922 and 182,212 action bytes. The old sender puts the first block in a separate by-hash transfer, returns the next two together, then switches back to a separate transfer. These transfers have their own pacing. An announcement is an unsolicited tip notification. A locator is a short description binding the exact bytes to fetch separately.

## Decision Log

- 2026-12-15. Keep the original announcement limit, request count, response budget, import validation, proof bytes and wire types. Apply cumulative byte accounting to requested ranges. This lets deployed peers receive larger pages without requiring a new protocol.
- 2026-12-15. Keep announcements diagnostic. The existing hash-bound target still controls requests. A gap in the node's local work must not be mistaken for a silent peer.
- 2026-12-15. Check both the retry timer and identical compact hints. Leave recovery pages eligible for their original exact retry so that a parent-bound recovery cursor survives ordinary request expiry.

## Context and Orientation

In `node/src/native/service.rs`, the range worker loads verified canonical rows, then chooses inline bodies or a locator. The existing checked sum of canonical bytes and the measured encrypted frame must each fit 8 MiB. The request is normally for 64 heights. `node/src/native/node_impl.rs` owns the target, request lifecycle and RPC status values. `node/src/native/mod.rs` owns shared limits and node state. Keep the status of any advertised heights separate from verified chain progress.

## Plan of Work

First test the historical sequence in the response formatter and round-trip the normal wire codec. Change only the budgeting rule for requested responses and retain one exact locator for an oversized first block. Then cover timed-out requests and expose a bounded, expiring diagnostic in both status RPCs. Exercise production Rust code with the report's size distribution, and run sync, transport, admission and fork regression tests. Update DESIGN.md and METHODS.md with the final behavior.

## Concrete Steps

Run from the linked Hegemon checkout, with a private target directory and the repository toolchain.

    cargo test --release --locked --offline -p hegemon-node --lib --no-default-features historical_sync
    cargo test --release --locked --offline -p hegemon-node --lib --no-default-features -- sync transport fork request_missing_blocks recovery_cursor stored_losing_compact_tip --test-threads=3
    cargo build --release --locked --offline --no-default-features -p hegemon-node --bin hegemon-node

## Validation and Acceptance

Require a single contiguous response for the reported mixed range and unchanged compact announcements for large tips. Verify the locator, body and frame limits, exact target binding, fork recovery, request cooldowns, closed mining gate during unresolved sync and separation of diagnostic observations. Record page counts separately from elapsed import times. No database reset, mining or shared-network restart is needed.

## Idempotence and Recovery

The tests use in-memory messages and disposable test directories. Re-run in a separate Cargo target directory. Revert this isolated patch to restore prior behavior. No persistent format changes are planned.

## Artifacts and Notes

Historical action sizes come from the read-only public explorer index. Never include peer identifiers, the reporter's attachments or live node state in a fixture.

## Interfaces and Dependencies

Use the existing native Rust sender, decoder and test harness without additional dependencies. Add a nullable numeric `sync_highest_announced_height` field alongside `sync_target_height`.

## Outcomes & Retrospective

The new size fixture failed on the previous sender at the first inline-prefix assertion. The patched sender returned one page both for the four-block example and for the full 29-block sequence. The release-mode tests passed 200 of 200 selected cases, including the existing socket tests on loopback. The node build, changed-file rustfmt check and whitespace check passed.

Separate isolated test processes used the real native P2P service on loopback. A dev chain used signed test bridge messages with payload lengths modeled on the public actions at heights 10,911 through 10,939. Each measurement starts just before the receiving service starts and ends at its exact matching 29th block hash with the sync gate open. The sender created the blocks before timing began. One run per pair, in seconds.

| Receiver | v0.11.7 sender | Patched sender |
| --- | ---: | ---: |
| v0.11.6 | 43.401 | 3.405 |
| v0.11.7 | 47.933 | 3.250 |
| Patched | 45.973 | 2.982 |

The original sender returned eight pages containing 1, 11, 1, 1, 1, 12, 1 and 1 blocks, with five separate by-hash requests. The patch returned all 29 in one page with zero by-hash requests. All six runs reached the same hash. The timings include connection setup and recurring announcement latency. They establish the effect of sender pacing on this fixture. They do not predict full historical proof verification time on a public network or the reporter's computer.

Final revision records the implementation, recovery exception and qualification before the separate release version bump.
