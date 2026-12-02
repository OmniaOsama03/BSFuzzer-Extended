"""Stage 3.3.5 offline safety tests. Zero BLE, zero oracle changes."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import run_stage335_validation as v
import audit_stage335_state_seeds as audit


class TestVerificationCatalog(unittest.TestCase):
    def test_catalog_seeds_have_exact_original_field_and_bytes(self):
        items=v.review_original_indices()
        self.assertEqual(set(items), {x.name for x in v.CASES})
        for case in v.CASES:
            row=items[case.name]
            self.assertEqual(row['original_seed'][0].startswith('pairing_') or
                             row['original_seed'][0]=='identity_information_pkt',True)
            self.assertEqual(len(bytes.fromhex(row['original_seed'][3])),row['expected_octets'])
            self.assertEqual(row['seed_index_1_based'],case.index)

    def test_no_duplicate_case_labels(self):
        self.assertEqual(len({c.name for c in v.CASES}),len(v.CASES))

    def test_no_unauthorized_state_or_link_layer_target(self):
        supported={'request_iocap','request_authentication','public_key_x',
                   'public_key_y','confirm','random','dhkey_check','phase3_identity_irk'}
        self.assertTrue(all(c.target in supported for c in v.CASES))

    def test_late_rounds_specified_and_only_for_round_targets(self):
        for c in v.CASES:
            self.assertEqual(c.round is not None, c.target in ('confirm','random'))
            if c.round is not None:
                self.assertIn(c.round,(1,20))
                if c.round == 1:
                    self.assertTrue(c.confirm_followup)

    def test_no_negative_or_zero_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            for stage,observe in [(0,1),(1,0),(-1,1),(1,-1)]:
                with self.subTest(stage=stage,observe=observe),self.assertRaises(ValueError):
                    v.args_for(v.CASES[0],plan_dir=Path(d),stage_timeout=stage,
                               observe_seconds=observe,live=False)

    def test_one_case_only_command_and_round_index_exact(self):
        with tempfile.TemporaryDirectory() as d:
            case=v.case_by_name('confirm_round20')
            argv=v.args_for(case,plan_dir=Path(d),stage_timeout=8,
                            observe_seconds=8,live=True)
            self.assertEqual(argv.count('--live'),1)
            self.assertIn('--round',argv)
            self.assertEqual(argv[argv.index('--round')+1],'20')
            self.assertEqual(argv[argv.index('--seed-index')+1],'85')
            self.assertNotIn('--target-state',argv)
            self.assertEqual(argv[1],str(v.STAGE334))

    def test_one_case_no_round_for_early_and_phase3(self):
        with tempfile.TemporaryDirectory() as d:
            for case in ('request_iocap','phase3_irk'):
                with self.subTest(case=case):
                    argv=v.args_for(v.case_by_name(case),plan_dir=Path(d),
                                    stage_timeout=8,observe_seconds=8,live=False)
                    self.assertNotIn('--round',argv)
                    self.assertIn('--plan',argv)
                    self.assertNotIn('--live',argv)

    def test_confirm_followup_explicitly_selected_only_for_confirm(self):
        with tempfile.TemporaryDirectory() as d:
            for case in v.CASES:
                argv=v.args_for(case,plan_dir=Path(d),stage_timeout=8,
                                observe_seconds=8,live=False)
                self.assertEqual('--confirm-followup-random' in argv,case.confirm_followup)
                if case.confirm_followup:
                    self.assertEqual(case.target,'confirm')
                    self.assertEqual(argv.count('--confirm-followup-random'),1)

    def test_missing_planning_directory_prevents_invocation(self):
        with self.assertRaises(ValueError):
            v.args_for(v.CASES[0], plan_dir=Path('/nonexistent/plan/stage335'),
                       stage_timeout=8,observe_seconds=8,live=False)

    def test_live_requires_extra_explicit_ack(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(v,'review_original_indices',return_value={}):
                with patch.object(v.subprocess,'run') as mocked:
                    with self.assertRaises(SystemExit) as raised:
                        v.main(['--live','--case','confirm_round20','--plan-dir',d])
                    self.assertEqual(raised.exception.code,2)
                    mocked.assert_not_called()

    def test_offline_list_does_not_invoke_probe(self):
        with patch.object(v.subprocess,'run') as mocked:
            self.assertEqual(v.main(['--list']),0)
            mocked.assert_not_called()

    def test_plan_delegates_exactly_one_case_and_propagates_error(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(v.subprocess,'run',return_value=types.SimpleNamespace(returncode=2)) as mocked:
                self.assertEqual(v.main(['--plan','--case','dhkey_check','--plan-dir',d]),2)
                self.assertEqual(mocked.call_count,1)
                self.assertEqual(mocked.call_args.args[0].count('--plan'),1)
                self.assertNotIn('--live',mocked.call_args.args[0])

    def test_live_ack_delegates_only_one_case(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(v.subprocess,'run',return_value=types.SimpleNamespace(returncode=0)) as mocked:
                self.assertEqual(v.main(['--live','--ack-one-live-case','--case','dhkey_check',
                                         '--plan-dir',d]),0)
                self.assertEqual(mocked.call_count,1)
                self.assertIn('--live',mocked.call_args.args[0])

    def test_source_seed_label_drift_blocks_execution(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            cfg=root/'config';cfg.mkdir()
            seed_dir=root/'data';seed_dir.mkdir()
            (cfg/'semfuzz_config.json').write_text(json.dumps({
                'llm':{'model_provider':'grok'},
                'semfuzz':{'field_seed_file_path':'${PROJECT_ROOT}/data/seeds.json'}}))
            (seed_dir/'seeds.json').write_text(json.dumps({'pairing_request_pkt':[
                ['pairing_request_pkt','SM_Pairing_Request','wrong_field','00']]*200}))
            with patch.object(v,'ROOT',root):
                with self.assertRaises(ValueError):
                    v.review_original_indices()


class TestStateSeedAudit(unittest.TestCase):
    def test_fresh_connection_ll_sequence_not_assumed_valid(self):
        row={'packet_name':'ll_connection_update_ind_pkt',
             'path':'ll_feature_req_pkt,ll_connection_update_ind_pkt'}
        self.assertEqual(audit.classify(row),'ll_only_candidate_requires_explicit_execution_policy')

    def test_ll_encryption_requires_security_preconditions(self):
        self.assertEqual(audit.classify({'path':'ll_feature_req_pkt,ll_enc_req_pkt'}),
                         'll_only_encryption_sequence_requires_security_preconditions')

    def test_smp_seed_never_auto_mapped_to_passkey_round(self):
        self.assertEqual(audit.classify({'path':'ll_feature_req_pkt,smp_pairing_random_pkt'}),
                         'has_smp_requires_passkey_semantic_mapping')

    def test_unknown_or_empty_tokens_blocked(self):
        for row in ({}, {'path':''},{'path':'ll_feature_req_pkt,'},
                    {'path':'ll_feature_req_pkt,who_knows'}):
            with self.subTest(row=row):
                self.assertEqual(audit.classify(row),'malformed_review_required')

    def test_full_dataset_counts_invariant_and_no_authorization(self):
        # Real read of committed source data. No plan-dependent claim here.
        data=json.loads((ROOT/'data/sem_seed/grok/state_seed_sc_parsed.json').read_text())
        self.assertEqual(len(data),350)
        counts=Counter(audit.classify(row) for row in data)
        self.assertEqual(counts['has_smp_requires_passkey_semantic_mapping'],257)
        self.assertEqual(counts['ll_only_encryption_sequence_requires_security_preconditions'],15)
        self.assertEqual(counts['ll_only_candidate_requires_explicit_execution_policy'],78)

    def test_unreviewed_state_seed_cannot_be_executed_from_validation_runner(self):
        parser_targets={item.target for item in v.CASES}
        self.assertTrue(all(not t.startswith('state_') for t in parser_targets))
        self.assertNotIn('ll_connection_update_ind_pkt',parser_targets)


if __name__=='__main__':
    unittest.main()
