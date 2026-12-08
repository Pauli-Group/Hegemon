# Disposable v0.12 launch-rules fixture

This deterministic manifest is a local integration-test vector, not a release manifest. It uses a deliberately easy PoW target, a non-launch message commitment, and the already-public pre-mainnet funding descriptor (no funding keys). Neither the production capability registry nor the ordinary compiled deployment recognizes it as an approved mainnet. No mint/spend authority is assigned to this fixture.

The explicit `mainnet-launch-rehearsal` build feature and a loopback-only configuration are required to boot it. The focused test uses the real mining template, PoW, native import, light-client verifier, batch sync and restart for the first four blocks. Since mint/spend authority is absent, the fixture tests treasury arithmetic separately rather than asserting a payout or spend. The final paid rehearsal must use an independently qualified fresh identity and disposable wallet under review.
