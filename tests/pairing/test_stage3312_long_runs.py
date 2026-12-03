"""Long run accounting tests with synthetic reports; no hardware/LLM access."""
from __future__ import annotations
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts import review_stage3312_long_runs as lr
from scripts.stage339_experiment_planner import digest
from srcs.Test_Seq_Generation.pairing_coverage_model import MODEL_ID

class TestLongRunReview(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        self.plan=root/'plan';self.plan.mkdir();(self.plan/'summary.json').write_text('{}')
        self.schedule=root/'schedule';self.schedule.mkdir()
        (self.schedule/'schedule.json').write_text('{}')
        self.manifest=self.schedule/'manifest_001.json'
        self.manifest.write_text(json.dumps({'cases':[{'kind':'field'}]}))
        self.run_dir=root/'run';self.run_dir.mkdir()
        self.log=self.run_dir/'batch_001_PRIVATE.log';self.log.write_text('CAMPAIGN_DIR='+str(root/'campaign')+'\n')
        self.schedule_data={'seed':72311,'case_budget':1,'reference_model':MODEL_ID}
        self.run={'kind':'stage339_bounded_host_development','experiment_seed':72311,
                  'planned_cases':1,'planned_batches':1,
                  'schedule_sha256':digest(self.schedule/'schedule.json'),
                  'plan_summary_sha256':digest(self.plan/'summary.json'),
                  'pairing_reference_model':MODEL_ID,'device_evidence_mode':'serial_file',
                  'runtime_policy':'absolute_monotonic_deadline_including_running_child_no_hidden_retries',
                  'time_limit_seconds':900,'elapsed_seconds':50.0,'require_device_identity':True,
                  'completed_batches':1,'verified_completed_cases':1,'device_identity_correlated_cases':1,
                  'status':'all_scheduled_batches_completed_under_selected_evidence_policy',
                  'runs':[{'batch':1,'manifest':str(self.manifest),'returncode':0,
                           'completed':True,'timed_out':False,
                           'child_stdout_sha256':digest(self.log),
                           'campaign_dir':str(root/'campaign'),'host_pass_cases':1,
                           'device_identity_correlated_cases':1,'identity_unverified_cases':0}]}
        self.write()
        self.patch=patch.object(lr,'inspect_schedule',return_value=(self.schedule_data,self.plan,[self.manifest]))
        self.patch.start();self.addCleanup(self.patch.stop)
        self.review_value={'campaign_dir':str(root/'campaign'), 'host_pass_cases':1,
                           'device_identity_correlated_cases':1,'identity_unverified_cases':0}
        self.child=patch.object(lr,'verified_batch_summary',return_value=self.review_value)
        self.child.start();self.addCleanup(self.child.stop)
        self.coverage={'model_id':MODEL_ID,'pairing_mode':'sc_passkey',
                      'state_ids':['connected','pairing_negotiated'],
                      'transition_ids':[['connected','pairing_negotiated']],
                      'covered_states':2,'covered_transitions':1}
        self.report_patch=patch.object(lr,'review_campaign',return_value=self.coverage)
        self.report_patch.start();self.addCleanup(self.report_patch.stop)

    def write(self):
        (self.run_dir/'batch_summary.json').write_text(json.dumps(self.run))

    def test_completed_run_review_credits_only_verified_trace(self):
        r=lr.review_one(self.schedule,self.run_dir)
        self.assertTrue(r['complete_under_selected_host_policy'])
        self.assertEqual(r['verified_completed_cases'],1)
        self.assertEqual(r['coverage_lower_bound']['covered_states'],2)
        self.assertEqual(r['coverage_lower_bound']['covered_transitions'],1)
        self.assertFalse(r['final_equal_budget_JustWorks_comparison_valid'])

    def test_refuses_premature_success_and_timeout(self):
        self.run['runs'][0]['timed_out']=True
        self.write()
        with self.assertRaisesRegex(ValueError,'Timed-out'):lr.review_one(self.schedule,self.run_dir)
        self.run['runs'][0]['timed_out']=False
        self.run['verified_completed_cases']=0
        self.write()
        with self.assertRaisesRegex(ValueError,'accounting mismatch'):lr.review_one(self.schedule,self.run_dir)

    def test_refuses_unverified_device_identity_in_strict_mode(self):
        self.review_value['device_identity_correlated_cases']=0
        with self.assertRaisesRegex(ValueError,'differs from live summary'):
            lr.review_one(self.schedule,self.run_dir)

    def test_refuses_unknown_or_reordered_batches(self):
        self.run['runs'][0]['batch']=2
        self.write()
        with self.assertRaisesRegex(ValueError,'ordered prefix'):lr.review_one(self.schedule,self.run_dir)

    def test_partial_run_does_not_invent_success(self):
        self.run['runs']=[]
        self.run['completed_batches']=0
        self.run['verified_completed_cases']=0
        self.run['device_identity_correlated_cases']=0
        self.run['status']='time_budget_reached_before_next_batch'
        self.write()
        r=lr.review_one(self.schedule,self.run_dir)
        self.assertFalse(r['complete_under_selected_host_policy'])
        self.assertEqual(r['coverage_lower_bound']['covered_states'],0)


class TestFiveSeedUncertainty(unittest.TestCase):
    def test_deterministic_bootstrap_interval(self):
        self.assertEqual(lr.bootstrap95([0.5]*5),[0.5,0.5])
        with self.assertRaisesRegex(ValueError,'Five independent'):
            lr.bootstrap95([0.3])

    def test_reject_repeated_seeds_or_mismatched_budgets(self):
        def fake(seed,budget=16):return {'run_dir':f'/fake/{seed}',
                'seed':seed,'planned_cases':budget,'time_limit_seconds':900,
                'evidence_mode':'serial_file','complete_under_selected_host_policy':True,
                'classification':'HOST_COMPLETE_DEVICE_IDENTITY_CORRELATED',
                'coverage_lower_bound':{k:0.5 for k in ('state_fraction','transition_fraction',
                'mode_reachable_state_fraction','mode_reachable_transition_fraction',
                'shared_core_state_fraction','shared_core_transition_fraction')}}
        with patch.object(lr,'review_one',side_effect=[fake(72311),fake(72311)]):
            with self.assertRaisesRegex(ValueError,'Duplicate run supplied'):
                lr.review_many([('s1','r1'),('s2','r2')])
        with patch.object(lr,'review_one',side_effect=[fake(72311),fake(72322,32)]):
            with self.assertRaisesRegex(ValueError,'Different case budgets'):
                lr.review_many([('s1','r1'),('s2','r2')])
        with patch.object(lr,'review_one',side_effect=[fake(s) for s in (72311,72322,72333,72344,72355)]):
            result=lr.review_many([('s','r')]*5,require_five=True)
            self.assertEqual(result['mode_reachable_state_fraction_seed_mean'],.5)
            self.assertFalse(result['final_contract_experiment_valid'])

if __name__=='__main__':unittest.main()
