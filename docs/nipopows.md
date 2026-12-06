# Native NiPoPoWs on Development networks

A full node can export a non-interactive proof that a specific block sits at least `k` blocks below a tip. Someone who knows that tip independently can verify the block's membership offline. The proof carries headers and superblock pointers. A shielded wallet still retrieves the output ciphertexts and trial-decrypts the relevant leaves.

| Development manifest | Difficulty | Genesis block hash |
| --- | --- | --- |
| `config/devnet/nipopow-asert.json` | Native ASERT from height 2 | `0x0f49f723c2ba0916fda6beaf5db48c5301a3e00fefa74a44afa45697a4953e09` |
| `config/devnet/nipopow-fixed.json` | Fixed Bitcoin80 target `0x207fffff` | `0x0055682cbce1281b998c551c983a4de43b1118d6ce0f95b85d8c07e45b3d1973` |

Only these exact validated manifest identities select the new rules. SHA256d miners still receive an 80-byte Bitcoin job. Historical pre-mainnet nodes and the ordinary Development profile retain their existing wire format.

## Run a local proof round trip

Build both programs from the repository root. This example starts one disposable ASERT network with loopback RPC and P2P. Time synchronization matters for mining because fresh headers have a 90-second future-skew limit. For a shared rehearsal, all miners must use the same manifest and the same `HEGEMON_SEEDS` list of hosts running that manifest. The shared pre-mainnet release has its own approved seed list, `hegemon.pauli.group:30333,devnet.hegemonprotocol.com:30333`.

```sh
cargo build --release --locked -p hegemon-node --bin hegemon-node -p wallet --bin hegemon-nipopow
HEGEMON_MINE=1 HEGEMON_MINE_THREADS=1 HEGEMON_BOOTSTRAP_AUTHORING=1 HEGEMON_SEEDS='' \
  target/release/hegemon-node --dev --tmp --network development \
  --network-manifest config/devnet/nipopow-asert.json \
  --listen-addr 127.0.0.1:30333 --rpc-port 9944 --rpc-methods safe
```

Once the node has mined at least 16 blocks, run the commands below in a second shell. Here the local full node is the trust source. For a remote proof, obtain the tip and expected block hash independently of the proof-serving peer. The new output path must be available. The small `m` and `k` values in this example make a short rehearsal possible.

```sh
block_hash() {
  curl -fsS http://127.0.0.1:9944 -H 'Content-Type: application/json' \
    --data "$(jq -nc --argjson h "$1" '{jsonrpc:"2.0",id:1,method:"chain_getBlockHash",params:[$h]}')" |
    jq -er '.result'
}
trusted_tip=$(block_hash 16)
subject_hash=$(block_hash 3)
genesis=0x0f49f723c2ba0916fda6beaf5db48c5301a3e00fefa74a44afa45697a4953e09
target/release/hegemon-nipopow --m 3 --k 4 fetch --subject-height 3 --tip "$trusted_tip" sample.proof
target/release/hegemon-nipopow --m 3 --k 4 verify --network asert --genesis "$genesis" \
  --trusted-tip "$trusted_tip" --subject-height 3 --subject "$subject_hash" sample.proof
```

The CLI prints the verified block, height and tip. The Rust verifier also returns the authenticated subject header, including its state and message roots, for applications that check a separate inclusion witness. Changing the trusted tip, the expected subject or the verifier's parameters causes verification to fail. Neither verification nor comparison opens a wallet or makes a network request.

## Comparing forks

Fetch two independent candidates with the same local genesis, `m` and `k`. Pass a different `--tip` or `--rpc` for each fork. For ASERT, include `--exact` on **both** fetches. The verifier derives difficulty from each parent, replays the interlink table, header MMR and cumulative work from genesis, and compares work, then height, then the smaller tip hash. Subject height zero works when only chain selection is needed.

```sh
target/release/hegemon-nipopow --m 3 --k 4 compare --network asert --genesis "$genesis" left.proof right.proof
```

On the fixed-target reference network, succinct comparison uses the optimistic Kiayias–Miller–Zindros prover and best-argument score. Only the superblock prefix contributes to the score. Extra evidence for the requested subject contributes no votes. If both divergent tails are contiguous, their verified fixed-target work permits exact comparison. Equal scores leave the preference unresolved. Fork comparison assumes at least one honest up-to-date proof source and the mining and network assumptions of the protocol. An isolated client can receive a stale fork from every peer. This implementation does not establish the paper's stronger adversarial goodness-aware guarantee. [Published protocol, Algorithms 3, 4 and 8](https://fc20.ifca.ai/preproceedings/74.pdf)

ASERT changes the work represented by a superblock. The succinct verifier checks the parent timestamp and expected target for each sampled header. These local checks cannot establish the total work of a skipped interval. A trusted tip supports succinct membership on ASERT. Comparing untrusted ASERT forks uses the linear exact mode within the proof size budget. Header verification also leaves transaction execution and data availability to full nodes.

## Commitments and proof limits

Each level records the height and canonical work hash of the latest ancestor satisfying `hash ≤ floor(target / 2^level)` in unsigned big-endian order. Updating with the parent replaces entries 0 through its own level and preserves higher entries. A final explicit genesis entry binds every opening to the trust root. The native metadata trailer encodes the count as a bincode fixed-width little-endian u64 followed by entries of 8-byte height and 32-byte hash.

The PoW history field commits to BLAKE3 of the bytes `hegemon.nipopow.history.v1`, one zero byte, the raw 32-byte header MMR root, the u16 little-endian entry count and the same ordered entries. A prover follows hash-addressed pointers from a single tip, so a concurrent reorganization cannot mix ancestors from different forks.

`hegemon_exportNiPoPoW` accepts one object with `subjectHeight`, `m`, `k`, optional `tipHash` and optional `exact`. The two Development manifests advertise this read-only method under the safe RPC policy. A node runs one export at a time and limits stored record decoding to 128 MiB per request. Its `proof` field contains hex-encoded binary proof bytes. The wire format begins with `HGNIPOW1` and carries SCALE-encoded parameters, mode, subject, ascending proof blocks and the immediate-parent witnesses needed at gaps. Each proof block opens its history field. Decoders check lengths before allocating.

The limits are 4 MiB per proof, 4,096 selected headers, at most one immediate-parent witness per selected header, 256 superblock levels plus genesis per header, and 65,536 traversal steps. Both parameters range from 1 to 256. Exact mode can reach a byte limit before the header-count limit. Development defaults are `m=24` and `k=12`. Deployment parameters require a chain-specific security and availability analysis.

## Tests and formal model

```sh
cargo test --release --locked -p consensus-light-client --lib
cargo test --release --locked -p hegemon-node --lib nipopow
(cd formal/lean && lake build Hegemon.Consensus.NiPoPoW)
```

The executable tests mine Bitcoin80 headers and exercise both real node profiles, including branch changes and restart. Lean proves properties of the finite interlink update, target inequality and burial depth. Linking those deterministic properties to a probabilistic ASERT fork-choice theorem remains separate research.
