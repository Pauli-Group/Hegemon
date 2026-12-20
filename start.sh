#!/usr/bin/env bash
# Never switch an existing service, store or mining configuration to another chain.
printf '%s\n' 'The v0.11 pre-mainnet launcher is retired. No node was started.
Disable any service that retries this launcher. Preserve the old data directory.

For v0.12 mainnet, follow docs/releases/V0.12.md. Verify the release, genesis
and seed list. Use the matching node and pins for the offline check.
Launch the node separately with an explicit --listen-addr, a separate mainnet
--base-path, local RPC and these network options
  --network mainnet --network-manifest config/mainnet/0.12/smzl.json

All miners must share the approved seed list to avoid forks. Unless rotated,
use HEGEMON_SEEDS="hegemon.pauli.group:30333,devnet.hegemonprotocol.com:30333".
Enable NTP or chrony because nodes reject blocks too far in the future.' >&2
exit 78
