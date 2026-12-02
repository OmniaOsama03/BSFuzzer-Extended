"""Stage 3.3.2 pure offline safety tests. NO Bluetooth, mutation or models."""
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT / 'scripts'))
import plan_stage33_mutations as planner
import review_stage33_execution as contract


class Stage332ExecutionContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.plan = planner.run(out=cls.root / 'plan')
        cls.evidence = contract.inspect(cls.plan)
        cls.review, cls.rows = contract.build_review(cls.evidence)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def duplicate(self, label):
        path = self.root / label
        if path.exists():
            shutil.rmtree(path)
        shutil.copytree(self.plan, path)
        return path

    def test_source_and_position_integrity_checked(self):
        self.assertEqual(len(self.rows), 4149)
        self.assertEqual(len(self.evidence['state_rows']), 350)
        self.assertEqual(self.review['execution_approved_count'], 0)

    def test_every_candidate_unapproved_and_no_fake_device_result(self):
        for row in self.rows:
            self.assertIs(row['execution_authorized'], False)
            self.assertEqual(row['transmission'], 'not_attempted')
            self.assertEqual(row['peer_observation'], 'not_observed')
            self.assertEqual(row['spec_validation'], 'not_evaluated')
            self.assertEqual(row['fault_classification'], 'not_assessed')
            self.assertNotIn('fuzz_result', row)

    def test_round_indices_are_1_through_20_not_new_states(self):
        confirms = {r['round_1_based'] for r in self.rows if r['selected_packet_key'] == 'pairing_confirm_pkt'}
        randoms = {r['round_1_based'] for r in self.rows if r['selected_packet_key'] == 'pairing_random_pkt'}
        self.assertEqual(confirms, set(range(1, 21)))
        self.assertEqual(randoms, set(range(1, 21)))
        self.assertTrue(self.review['policy_proposal']['coverage']['confirm_round_number_is_a_parameter_not_an_automatic_new_state'])

    def test_default_xml_gap_remains_visible_not_autofixed(self):
        self.assertEqual(self.review['xml_prechecks']['xml_packet_missing'], 3590)
        self.assertEqual(self.review['xml_prechecks']['xml_precheck_ok'], 559)
        self.assertEqual(sum(self.review['xml_prechecks'].values()), 4149)
        self.assertTrue(any(r['xml_metadata_readiness'] == 'static_check_blocked' for r in self.rows))

    def test_state_and_unscheduled_targets_remain_unapproved(self):
        self.assertTrue(all(r['execution_authorized'] is False for r in self.evidence['state_rows']))
        self.assertTrue(all(r['execution_authorized'] is False for r in self.evidence['unused']))
        self.assertGreater(self.review['unscheduled_packet_types'], 0)

    def test_crypto_policy_is_fail_closed_and_not_an_executable_path(self):
        policy = self.review['policy_proposal']
        self.assertEqual(policy['approval'], 'NOT_APPROVED_FOR_EXECUTION')
        self.assertEqual(policy['cryptography']['after_mutation'],
                         'STOP until a separately reviewed, target-specific continuation policy exists')
        self.assertTrue(policy['mutation']['no_silent_repair_of_packet_or_authentication_values'])
        self.assertTrue(policy['mutation']['no_implicit_xml_width_fallback'])
        self.assertTrue(policy['mutation']['no_claim_of_air_delivery_from_driver_send'])
        self.assertTrue(policy['observations']['separate_axes_required'])

    def test_field_seed_value_tampering_rejected(self):
        path = self.duplicate('tamper_field')
        data = (path / 'field_positions.jsonl').read_text().splitlines()
        row = json.loads(data[0])
        row['mutation_unmodified'][-1] = 'deadbeef'
        data[0] = json.dumps(row)
        (path / 'field_positions.jsonl').write_text('\n'.join(data) + '\n')
        with self.assertRaisesRegex(ValueError, 'Field planner report differs'):
            contract.inspect(path)

    def test_candidate_order_tampering_rejected(self):
        path = self.duplicate('tamper_order')
        lines = (path / 'field_positions.jsonl').read_text().splitlines()
        lines[0], lines[1] = lines[1], lines[0]
        (path / 'field_positions.jsonl').write_text('\n'.join(lines) + '\n')
        with self.assertRaisesRegex(ValueError, 'Field planner report differs'):
            contract.inspect(path)

    def test_state_mapping_forgery_rejected(self):
        path = self.duplicate('tamper_state')
        lines = (path / 'state_inventory.jsonl').read_text().splitlines()
        row = json.loads(lines[0])
        row['execution_authorized'] = True
        lines[0] = json.dumps(row)
        (path / 'state_inventory.jsonl').write_text('\n'.join(lines) + '\n')
        with self.assertRaisesRegex(ValueError, 'State planner report differs'):
            contract.inspect(path)

    def test_source_hash_mismatch_rejected(self):
        path = self.duplicate('tamper_hash')
        summary = json.loads((path / 'summary.json').read_text())
        key = next(iter(summary['input_sha256']))
        summary['input_sha256'][key] = '0' * 64
        (path / 'summary.json').write_text(json.dumps(summary))
        with self.assertRaisesRegex(ValueError, 'Planner input changed'):
            contract.inspect(path)

    def test_summary_type_mismatch_rejected(self):
        path = self.duplicate('tamper_kind')
        summary = json.loads((path / 'summary.json').read_text())
        summary['kind'] = 'live_execution'
        (path / 'summary.json').write_text(json.dumps(summary))
        with self.assertRaisesRegex(ValueError, 'Not an understood'):
            contract.inspect(path)

    def test_missing_rows_rejected_not_silently_skipped(self):
        path = self.duplicate('tamper_truncate')
        lines = (path / 'field_positions.jsonl').read_text().splitlines()
        (path / 'field_positions.jsonl').write_text('\n'.join(lines[:-1]) + '\n')
        with self.assertRaisesRegex(ValueError, 'Field planner report differs'):
            contract.inspect(path)

    def test_no_implicit_file_write_and_optional_report_outside_repo(self):
        dest = self.root / 'output_review'
        contract.main(['--plan-dir', str(self.plan), '--verify'])
        self.assertFalse(dest.exists())
        contract.write_review(dest, self.review, self.rows)
        self.assertTrue((dest / 'execution_contract.json').is_file())
        with (dest / 'candidate_review.jsonl').open() as stream:
            self.assertEqual(sum(1 for _ in stream), 4149)
        with self.assertRaises(FileExistsError):
            contract.write_review(dest, self.review, self.rows)

    def test_refuse_write_into_repository(self):
        with self.assertRaisesRegex(ValueError, 'outside'):
            contract.write_review(ROOT / 'stage33_mistake', self.review, self.rows)

    def test_no_bluetooth_cryptography_or_execution_imports_in_design(self):
        source = (ROOT / 'scripts/review_stage33_execution.py').read_text()
        for forbidden in ('Bluetooth_SUL', 'NRF52Dongle', 'packet_send_received_fuzz',
                          'driver.send(', 'run_full_passkey_pairing(', 'ModelConfig'):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
