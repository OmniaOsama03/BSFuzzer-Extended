"""Pure offline checks of Stage 3.1 development smoke selection (no BLE)."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('stage31_one_case', ROOT/'scripts/run_stage31_one_mutation.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

class OneCasePlanTests(unittest.TestCase):
    def test_plan_is_exactly_one_original_confirm_field_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'s.json'
            path.write_text(json.dumps({'pairing_confirm_pkt':[MODULE.SEED]}))
            plan = MODULE.validate_plan(path)
        self.assertEqual(plan['expected_field_candidate_events'], 1)
        self.assertEqual(plan['target_step'], 'first_pairing_confirm')
        self.assertEqual(plan['required_unmutated_prefix'][-1], 'smp_pairing_public_key_pkt')

    def test_refuse_seed_not_in_original_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'s.json'
            path.write_text(json.dumps({'pairing_confirm_pkt': []}))
            with self.assertRaisesRegex(ValueError, 'does not exist'):
                MODULE.validate_plan(path)

if __name__ == '__main__':
    unittest.main()
