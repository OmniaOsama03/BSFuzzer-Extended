"""Offline smoke checks for the run-envelope creation utility."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[2] / 'scripts' / 'prepare_experiment_run.py'
spec = importlib.util.spec_from_file_location('prepare_experiment_run', SRC)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TestRunEnvelope(unittest.TestCase):
    def test_directory_and_metadata_created_without_creating_fake_results(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {'BSFUZZ_PAIRING_TYPE': 'sc',
                                         'OPENAI_API_KEY': 'secret-example',
                                         'XAI_API_KEY': 'also-secret'}, clear=True):
                d = mod.create_run(output_root=Path(temp), phase='development',
                                   pairing='justworks', seed=7, duration_seconds=60,
                                   max_tests=12, firmware_id='test-firmware')
            record = json.loads((d / 'manifest.json').read_text())
            self.assertEqual(record['random_seed'], 7)
            self.assertEqual(record['status'], 'PREPARED_NOT_EXECUTED')
            self.assertEqual(record['hardware']['firmware_id'], 'test-firmware')
            self.assertTrue((d / 'raw').is_dir())
            self.assertTrue((d / 'derived').is_dir())
            self.assertFalse((d / 'raw' / 'mutations.jsonl').exists())
            contents = (d / 'manifest.json').read_text()
            self.assertNotIn('secret-example', contents)
            self.assertNotIn('also-secret', contents)

    def test_incorrect_pairing_configuration_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {'BSFUZZ_PAIRING_TYPE': 'sc'}, clear=True):
                with self.assertRaisesRegex(ValueError, 'requires BSFUZZ_PAIRING_TYPE'):
                    mod.create_run(output_root=Path(temp), phase='pilot',
                                   pairing='passkey', seed=3, duration_seconds=None,
                                   max_tests=None, firmware_id=None)

    def test_final_requires_frozen_details(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {'BSFUZZ_PAIRING_TYPE': 'sc'}, clear=True):
                with self.assertRaisesRegex(ValueError, 'final runs require'):
                    mod.create_run(output_root=Path(temp), phase='final',
                                   pairing='justworks', seed=3, duration_seconds=None,
                                   max_tests=None, firmware_id=None)

    def test_no_unsafe_label(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, 'label must'):
                mod.create_run(output_root=Path(temp), phase='development',
                               pairing='justworks', seed=1, duration_seconds=None,
                               max_tests=None, firmware_id=None, label='../escape')


if __name__ == '__main__':
    unittest.main()
