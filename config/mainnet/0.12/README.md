# Hegemon 0.12.0 SMZL mainnet identity

Use [smzl.json](smzl.json) with [smzl.pins.json](smzl.pins.json) in release mode. H0 is fixed at 2026-12-18 09:00 Calgary time (15:00 UTC, 1797606000000 ms). At 100 PH/s and 60 seconds the initial Bitcoin80 compact target is `0x1903130f`. The timestamp anchors ASERT. It does not schedule a service start.

For an offline selection check from the repository root, use the qualified executable and compare the result with the pinned identity.

    target/release/hegemon-node launch-smzl --check --mode release \
        --network-manifest config/mainnet/0.12/smzl.json \
        --pins config/mainnet/0.12/smzl.pins.json

The ordinary executable requires `--network mainnet`, the matching manifest and an explicit listener. Omission of the network or explicit `--network legacy` selects Legacy without a manifest. Use separate data directories. Public endpoints and operational startup require separate operator instructions.

The `smzl-PROVISIONAL.*` files are historical CPU test vectors. Ordinary builds reject them. See [activation, verification and release requirements](../../../docs/releases/V0.12.md). A passing selection check grants no production authority.
