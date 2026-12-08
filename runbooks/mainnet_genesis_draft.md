# Hegemon v0.12 mainnet genesis (draft)

**Not release or production authorization.** A new genesis starts with no issued supply and inherits no testnet state. Preserve pre-mainnet operators' data directories, chain identity, and historical activation behavior.

## Genesis message

The launch message is **Au nom de la liberté**. Its SHA-256 digest is:

    6e0e9a10bf240fcaced1a58c33d7a00a8a5a72ee36de4dc88bc88372e772730a

Hash the exact UTF-8 bytes, with the precomposed é, no quotation marks, and no trailing newline. Put the lowercase digest, without a prefix, in the mainnet manifest's `genesis_message_sha256`. The node incorporates the typed canonical manifest into its chain ID, which is an input to block zero. The wallet and release checker use the same canonical field order. Omitting the field preserves previous manifest identity. Adding the commitment does not activate any consensus or proof route.

Freeze a final manifest only after agreeing on timestamp, starting target, compiled rules, the public treasury address and the successful restore of its backup. Publish the phrase, canonical manifest, resulting chain ID, genesis hash and candidate hashes together. No secrets are manifest inputs.

## Integration and release gates still open

- [x] Add the marker to the native manifest, the wallet's readback validation, and the release manifest checker, preserving existing manifest identity.
- [x] Bring the deployed ASERT arithmetic and vectors into the draft and add a dedicated fresh-genesis anchor calculation. This arithmetic is separate from network activation; existing live schedules are unchanged.
- [x] Bring the deployed treasury batch accounting into the draft and retain its block-1 accrual and block-60 payout vectors. The draft uses this for the reviewed launch rules, not to change the retained pre-mainnet schedule.
- [ ] Review the imported deployed v0.11.6 runtime delta on current main. The draft carries the combined and time-rolling code, keeping pre-mainnet’s original upgrades at heights 18,660 and 28,860. It does not import unrelated release receipts or authorize a release.
- [ ] Review the wired fresh-launch schedule across mining, normal/batch import, history replay, and light-client validation. Block one uses the genesis target and the adopted version/time rolling rules. The fixed ASERT reference is the actual genesis timestamp minus one target interval. The header has its own committed rules identity. Mainnet CLI fails closed for an unapproved manifest instead of authoring under fallback rules. The draft has no approved production chain ID.
- [ ] Accrue 20% of scheduled subsidy per accepted block from block one, with first treasury payout at block 60. Establish exact launch-genesis authorization for V8 minting and spending through normal review. Do not grant authorization just because a manifest parses or copy the disposable staging policy. Resolve proof-identity implications of any version and lockfile changes before pinning proofs.
- [ ] On the exact qualified release candidate, use a fresh namespace and disposable keys to repeat paid mining, wallet sync and an actual disposable spend of the first reward once eligible at block 121. Compare independent sync and restart. Verify treasury payout and rehearse treasury maturity and consolidation separately without production funds.

The draft integration tests cover first-block PoW, light-client verification, a separate native batch import and restart, and unchanged historical activation boundaries. These use disposable loopback fixtures and do not grant mint or spend authority.

The separate isolated December 8 run covered the first miner reward, treasury payout, 120-block maturity boundary, independent relay import and restart. No spend was submitted. The disposable staging network ID and authorization are intentionally not in this draft.
