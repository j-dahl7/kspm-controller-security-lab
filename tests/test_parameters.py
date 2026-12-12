import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from prepare_run import validate_operator_cidr, verify_patch
from unittest.mock import patch

SUB = '00000000-0000-0000-0000-000000000001'


class ParameterBoundaries(unittest.TestCase):
    def test_version_preflight_checks_the_exact_region_and_patch(self):
        profile = {'version': '1.35', 'patchVersions': {'1.35.8': {}}}
        with patch('prepare_run.az_json', return_value={'values': [profile]}) as read:
            verify_patch(SUB, 'eastus', '1.35.8')
            args = read.call_args.args[0]
            self.assertIn('/locations/eastus/kubernetesVersions?', args[-1])
            self.assertEqual(args[:5], ['rest', '--method', 'get', '--subscription', SUB])
        for rows in (None, [], [profile, profile], [dict(profile, isPreview=True)],
                     [dict(profile, patchVersions={'1.35.9': {}})], [dict(profile, patchVersions=[])]):
            with self.subTest(rows=rows), patch('prepare_run.az_json', return_value={'values': rows}):
                with self.assertRaises(ValueError):
                    verify_patch(SUB, 'eastus', '1.35.8')
        with patch('prepare_run.az_json') as read:
            with self.assertRaises(ValueError):
                verify_patch(SUB, 'eastus', '1.35')
            read.assert_not_called()

    def test_accepts_one_public_operator(self):
        self.assertEqual(validate_operator_cidr('8.8.8.8/32'), '8.8.8.8/32')

    def test_rejects_open_private_broad_or_invalid_ranges(self):
        for value in ['0.0.0.0/0', '8.8.8.0/24', '192.168.1.1/32', '127.0.0.1/32',
                      '::/0', '::1/128', '8.8.8.8/24', '', 'not-an-ip']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_operator_cidr(value)


if __name__ == '__main__':
    unittest.main()
