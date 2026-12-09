# Forward verified peer tips promptly on v0.11.6

## Purpose and context

An operator can choose to relay a newly verified peer block as soon as it wins fork choice. On the deployed v0.11.6 tag (`36e4ded8a0519bf115b96c1d49f50622e6f7f4c3`), a miner already announces a local win promptly, while a relay normally waits for its two-second timer. The change is local to a sender. The output is a node-only candidate for the December 14 pre-mainnet trial, with macOS arm64 and Linux x86_64 artifacts.

## Progress and decisions

- [x] Start from the exact published v0.11.6 source and check the deployed executables against the public checksums.
- [x] Implement an off-by-default wakeup in the native sync worker. Successful peer imports distinguish winners from duplicates, failed checks, and losing branches. The periodic worker and the event share one encoder.
- [x] Reuse the existing inline block and exact locator carriers. Retain one retry hash after a rejected local locator enqueue, and let a later periodic tick retry it at a bounded rate.
- [x] Verify the final source and executable on both hosts and qualify fork, reconnect, and backpressure behavior. The qualification record and checksums accompany the two node binaries.

## Validation and acceptance

Run `cargo test --release --locked -p hegemon-node --lib --no-default-features -- sync_control_`. Exercise import, fork, and relay regressions on this checkout. Build each candidate using the pinned toolchain with `cargo build --release --locked --no-default-features -p hegemon-node --bin hegemon-node`. Verify executable hashes, positive proof fixtures, rejection controls, and the release proof identity.

On Hegemini and hegemon-dev, use isolated native peers on the existing pre-mainnet profile, private temporary node directories and authenticated loopback tunnels. Start with forwarding unset, then enable it in the middle peer and compare delivery of the same block. Measure the interval from middle-node verification to the outbound offer as well as verification at the last peer. Record exact canonical hashes. Test losing and winning forks, missed offers, and the existing stock retrieval of an oversized block. Compare any observed liveness limit with a stock control on the same fixture.

## Recovery

All test nodes use disposable state and exit independently of installed services. An operator can unset `HEGEMON_IMMEDIATE_FORWARD` and restart with the same network arguments and data directory. The published v0.11.6 binary can also replace the candidate at the next controlled restart.

## Outcome

The final Linux and macOS executables passed five valid proof fixtures and 30 rejection controls apiece. All 54 focused native tests passed. Each host ran the forwarding role across the real host link with stock peers. An official receiver recovered after a broken session and verified a two-spend oversized block from its exact locator. Equal-height and longer higher-work forks converged. In a separate genesis-divergent test the shorter higher-work branch was not discovered within 60 seconds by either stock or the candidate. This limit occurs before a new canonical tip is available to forward.

The evidence, per-platform checksums, source patch, and Monday operator instructions accompany the binaries under `output/releases/v0.11.6-immediate-forward-rc1` in the working project.
