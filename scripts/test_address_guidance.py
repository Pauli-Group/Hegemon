"""Offline checks for user and AI instructions. No wallet, RPC or build required."""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CORE = (
    'README.md', 'DESIGN.md', 'METHODS.md', 'wallet/README.md',
    'AGENTS.md', 'CLAUDE.md',
    '.claude/skills/hegemon-testnet-join/SKILL.md',
    '.codex/skills/hegemon-testnet-join/SKILL.md',
    'docs/API_REFERENCE.md', 'docs/mining/BITCOIN_ASIC_MINING.md',
    'runbooks/miner_wallet_quickstart.md',
)
GUIDES = CORE + (
    'docs/POOL_INTERFACES.md', 'docs/USER_PRIVACY_GUIDELINES.md',
    'docs/COMPLIANCE_ARCHITECTURE.md', 'runbooks/commitment_proof_da_e2e.md',
    'runbooks/authoring_pool_upgrade.md', 'runbooks/pre_mainnet_rehearsal.md',
    'runbooks/two_node_remote_setup.md', 'runbooks/bootnode_setup.md',
)


class AddressGuidance(unittest.TestCase):
    def test_current_payout_and_viewing_boundary(self):
        for path in GUIDES:
            with self.subTest(path=path):
                doc = (ROOT / path).read_text(encoding='utf-8').lower()
                self.assertIn('v5', doc)
                self.assertRegex(doc, r'watch[-_ ]only')
                if path in CORE:
                    self.assertIn('2,672', doc)

    def test_no_retired_recipe_or_truncated_destination(self):
        obsolete = re.compile(
            r'\b(?:legacy|v[34]|version [34])[- ](?:shielded[- ])?address(?:es)?\b'
            r'|\baddress[- ]v[34]\b|shca1qv[a-z0-9]{6,}'
            r'|(?:addr(?:ess)?|character|shca1).{0,80}\b2,?634\b'
            r'|\b2,?634\b.{0,80}(?:addr(?:ess)?|character|shca1)'
            r'|version\s*=\s*3.{0,60}crypto_suite\s*=\s*crypto_suite_gamma',
            re.I,
        )
        for path in GUIDES + ('scripts/package_v011_release.py',):
            with self.subTest(path=path):
                for line, text in enumerate((ROOT / path).read_text(encoding='utf-8').splitlines(), 1):
                    self.assertIsNone(obsolete.search(text), f'{path} line {line}')

    def test_wire_size_matches_operator_instructions(self):
        payload = 1 + 2 + 4 + 4 * 8 + 7 * 8 + 1568
        encoded = len('shca1') + (8 * payload + 4) // 5 + 6
        for path in ('DESIGN.md', 'METHODS.md', 'wallet/README.md'):
            doc = (ROOT / path).read_text(encoding='utf-8')
            self.assertIn(f'{payload:,}', doc)
            self.assertIn(f'{encoded:,}', doc)
            self.assertIn('ML-KEM', doc)


if __name__ == '__main__':
    unittest.main()
