# v0.12 mainnet genesis candidate

This is a rehearsal and review checklist, not a launch manifest or deployment procedure.

- The manifest commits to SHA-256 of the exact UTF-8 NFC string `Au nom de la liberté`, without a trailing newline. The digest is `6e0e9a10bf240fcaced1a58c33d7a00a8a5a72ee36de4dc88bc88372e772730a`.
- ASERT anchors at genesis. Version and timestamp rolling and treasury accrual start at height 1; the first 20% treasury payout occurs at height 60. The separately pinned pre-mainnet manifest and its activation heights are not reinterpreted.
- The separate mainnet rehearsal workflow verifies height-one mining, light-client validation, native import and restart. The opt-in fixture requires loopback networking and an isolated database; it is not an accepted production launch identity.
- The v0.11 release checker and its historical receipts cannot qualify this candidate. Review the deployed-runtime reconciliation separately from the new genesis rules. The final production manifest, exact proof relation/source closure and binary evidence require their own review. Do not change v0.11 hashes to make the candidate pass.
- Before publication, verify the final candidate with two isolated nodes: identical genesis, matching reward and treasury totals, a temporary-wallet reward that actually matures and is spent, and acceptance and replay of that spend on the second node. A spending test on the Development chain does not establish this. Use no production wallet keys in rehearsal.
