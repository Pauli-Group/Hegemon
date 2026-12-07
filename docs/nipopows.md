# FlyClient on the ASERT Development network

A full node can export a short proof that a buried header belongs to a tip. A verifier supplies the tip hash independently, along with the subject hash and its expected height. This authenticates the complete header and its application roots. The public pre-mainnet schedule has no FlyClient activation. Starting a wallet from genesis alone also requires a qualified way to select among competing tips.

The isolated manifest is `config/devnet/flyclient-asert.json`. Its chain ID is `fa6d1b21ba3a5c366e95c54e8f4f4703cf7e516041c80598797a74d3aefd5b66` and its genesis hash is `28fe1379a3e13b3f1c86a590be0d4891661984bf7a64e3e62877e82f3b7145f7`. It uses ordinary unfunded Development policy, Bitcoin80 version and time rolling from height one, and native ASERT from height two. Height one inherits the genesis target. The golden genesis, initial time and target are built into the verifier. The first mined block has an empty work frontier. Subsequent mining jobs bind their parents’ ordered work histories.

## Local round trip

From the repository root, start one disposable node with loopback listeners. Keep NTP or chrony enabled. A fresh header may be at most 90 seconds ahead of the admitting node. For a shared rehearsal set `HEGEMON_SEEDS` to peers running this manifest and configure every miner with the same seeds. The separately operated public network’s approved seeds are `hegemon.pauli.group:30333,devnet.hegemonprotocol.com:30333`. The example uses an empty seed list for its isolated process.

```sh
cargo build --release --locked -p hegemon-node --bin hegemon-node -p wallet --bin hegemon-nipopow
HEGEMON_MINE=1 HEGEMON_MINE_THREADS=1 HEGEMON_BOOTSTRAP_AUTHORING=1 HEGEMON_SEEDS='' \
  target/release/hegemon-node --dev --tmp --network development \
  --network-manifest config/devnet/flyclient-asert.json \
  --listen-addr 127.0.0.1:30333 --rpc-port 9944 --rpc-methods safe
```

Once height 16 has been mined, run these commands in another shell. Here the operator’s own validating node supplies the trusted tip. When fetching from a remote proof server, supply your independently authenticated tip. Choose a new output filename.

```sh
block_hash() {
  curl -fsS http://127.0.0.1:9944 -H 'Content-Type: application/json' \
    --data "$(jq -nc --argjson h "$1" '{jsonrpc:"2.0",id:1,method:"chain_getBlockHash",params:[$h]}')" |
    jq -er '.result'
}
trusted_tip=$(block_hash 16)
subject=$(block_hash 3)
target/release/hegemon-nipopow fetch --subject-height 3 --tip "$trusted_tip" block-3.proof
target/release/hegemon-nipopow verify --subject-height 3 --subject "$subject" \
  --trusted-tip "$trusted_tip" --depth 13 block-3.proof
```

## Verification and resource use

The read-only RPC `hegemon_exportNiPoPoW` accepts one object with `subjectHeight` and optional `tipHash`. Omitting the hash pins the node’s best tip at request start. The subject must be mined and precede the tip. Retained side branches remain addressable by hash. Native peers on this Development network can request the same bytes over its encrypted transport. Use `hegemon-nipopow fetch --peer 127.0.0.1:30333 --tip "$trusted_tip" --subject-height 3 peer.proof`. The 48-byte request on protocol `HGFC` begins with `HGFLYR01` and carries the tip hash and little-endian subject height. A peer can return `HGFLYN01` if it cannot serve an opening. Requests share one export slot. Mining and import write a compact header index in the same storage transaction as each block. An opening reads at most 65 small, hash-addressed rows regardless of transaction-body size. An older Development database can fall back to full records with a 128 MiB read budget.

A proof begins with `HGFLYC01`, then two fixed-width SCALE headers, the subject’s preceding point, the tip frontier and the subject’s siblings in bottom-up order. Each summary occupies 180 bytes. The number of peaks is the population count of tip height minus one. Each sibling combines two equally sized, adjacent, aligned intervals. The decoder bounds the envelope at 25,088 bytes and checks the exact array lengths before allocating. The verifier reconstructs native work coordinates and both header commitments. Header authentication still leaves transaction execution to full nodes. A shielded wallet still obtains ciphertexts, checks its scan coverage, trial-decrypts each relevant leaf and obtains current spent-state data.

```sh
bash scripts/check_flyclient_formal.sh
cargo test --release --locked -p consensus-light-client --lib flyclient::tests -- --nocapture
cargo check --release --locked -p consensus-light-client --no-default-features
cargo test --release --locked -p hegemon-node --lib flyclient_
python3 scripts/rehearse_flyclient_membership.py
```

In the deterministic header benchmark, a subject at height 37 opened under histories of 4,096, 8,192 and 16,384 genuinely mined headers using 3,841, 4,021 and 4,201 bytes, respectively. Opening the subtree required 12, 13 and 14 child lookups. These measurements describe one membership opening under a supplied tip.

## Genesis-only bootstrap qualification

ASERT updates a compact integer target at every height. The heights, times and targets at two ends of an interval do not determine its attainable native work. Lean checks four leaves with identical boundary targets and two feasible work totals, 4,033,916 and 4,034,119. The intervening value 4,034,118 has no legal interior timestamps. The Rust checker reconstructs a timestamp witness and the exact compact-target work. An 8,192-block schedule alternating around nominal time compresses to at most five runs. A valid schedule advancing 61 seconds per height requires 8,192 runs with this encoding.

The weighted sampling argument has a distinct obligation. Lean bounds passing work by the sum of independently paid leaf work in a binding commitment model. For a fixed transcript, 1,024 independent draws from a covering work window miss a suffix that is at least half invalid with probability at most 2⁻²⁵⁶. Counting up to 2¹²⁸ attempts would give at most 2⁻¹²⁸ if each attempt satisfied the stated sampling bound. An honest-work bound on valid ASERT forks alone does not establish that bound for a prover committing to an invalid history. Adaptive tip selection and transcript grinding also require a reduction for the deployed hash construction. The public profile and a genesis-only wallet comparator depend on these results. [FlyClient, Section 6](https://eprint.iacr.org/2019/226)
