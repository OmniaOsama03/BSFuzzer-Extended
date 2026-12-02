"""Offline tests for the Stage 3.3.1 non-executing planning logic."""
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts' / 'plan_stage33_mutations.py'
spec = importlib.util.spec_from_file_location('stage33_planner', SCRIPT)
planner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planner)


class Stage33PlannerTests(unittest.TestCase):
    def test_rejects_ambiguous_canonical_source(self):
        with self.assertRaises(ValueError):
            planner.canonical_from_source('x = 1')

    def test_reference_consistency_and_round_mapping(self):
        path = planner.canonical_from_source(planner.FUZZER.read_text())
        prefix = planner.reference_prefix_from_source(planner.FULL_PAIRING.read_text())
        self.assertEqual(path[:len(prefix)], prefix)
        positions = planner.step_info(path)
        confirms = [p for p in positions if p['phase'] == 'phase2_passkey_confirm']
        randoms = [p for p in positions if p['phase'] == 'phase2_passkey_random']
        self.assertEqual([p['round_1_based'] for p in confirms], list(range(1, 21)))
        self.assertEqual([p['round_1_based'] for p in randoms], list(range(1, 21)))

    def test_occurrences_seed_unchanged_and_no_state_mapping(self):
        path = ['smp_pairing_request_pkt', 'smp_pairing_confirm_pkt',
                'smp_pairing_random_pkt', 'smp_pairing_confirm_pkt', 'smp_pairing_random_pkt',
                'smp_pairing_dhkey_check_pkt']
        seed = ['pairing_confirm_pkt', 'BTLE_DATA', 'RFU', 'ff']
        data = {'pairing_confirm_pkt': [seed], 'identity_information_pkt': [seed]}
        states = [{'packet_name': 'x', 'path': 'smp_pairing_random_pkt'}]
        fields, state, unused = planner.make_plan(data, states, path,
                                                   {'BTLE_DATA': {'RFU': '8'}})
        self.assertEqual(len(fields), 2)
        self.assertEqual([r['round_1_based'] for r in fields], [2, 1])
        self.assertEqual([r['candidate_index_in_current_field_loop'] for r in fields], [1, 2])
        self.assertEqual(fields[0]['mutation_unmodified'], seed)
        self.assertTrue(all(not r['execution_authorized'] for r in fields + state + unused))
        self.assertIsNone(state[0]['injection_step_0_based'])
        self.assertEqual(unused[0]['category'], 'later_smp_possible_phase3')

    def test_xml_missing_and_oversize_are_distinct(self):
        meta = {'BTLE_DATA': {'RFU': '4'}}
        self.assertEqual(planner.check_width(['p', 'BTLE_DATA', 'RFU', 'ff'], meta), 'value_exceeds_xml_width')
        self.assertEqual(planner.check_width(['p', 'BTLE_DATA', 'RFU', '0f'], meta), 'xml_precheck_ok')
        self.assertEqual(planner.check_width(['p', 'MISSING', 'RFU', 'ff'], meta), 'xml_packet_missing')


if __name__ == '__main__':
    unittest.main()
