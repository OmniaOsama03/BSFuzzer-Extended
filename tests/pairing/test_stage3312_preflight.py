"""Stage3312 comprehensive OFFLINE tests; never call BLE/driver/LLM."""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import stage3312_preflight as pf
from scripts import stage339_experiment_planner as sched
from scripts import plan_stage33_mutations as planner
from scripts import run_stage339_batches as batch


class ActualUploadedInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.temp.name)
        cls.orig_env=os.environ.copy()
        xml=planner.ROOT/'data/sem_seed/merged_augmented.xml'
        cls.xml=xml
        os.environ['BSFUZZ_XML_PATH']=str(xml.resolve())
        os.environ['BSFUZZ_XML_SHA256']=pf.EXPECTED_XML_SHA
        cls.plan=planner.run(out=cls.root/'plan',xml_override=xml)
        sched.main(['--plan-dir',str(cls.plan),'--out-dir',str(cls.root/'schedule'),
                    '--seed','72311','--case-budget','607'])
        cls.schedule=cls.root/'schedule'
    @classmethod
    def tearDownClass(cls):
        os.environ.clear();os.environ.update(cls.orig_env)
        cls.temp.cleanup()

    def test_full_static_inventory_and_five_seed_policy(self):
        frozen,manifests,_=pf.frozen_inputs(self.schedule,require_607=True)
        self.assertEqual(frozen['selected_candidates'],607)
        self.assertEqual(frozen['batches'],38)
        self.assertEqual(frozen['blocked_authenticated_state_sequences'],260)
        self.assertEqual(frozen['authorized_authenticated_state_sequences'],0)
        self.assertEqual(len(manifests),38)
        self.assertEqual(frozen['xml_sha256'],pf.EXPECTED_XML_SHA)

    def test_ambiguous_xml_is_not_silently_replaced(self):
        with patch.dict(os.environ,{'BSFUZZ_XML_PATH':'','BSFUZZ_XML_SHA256':''}):
            with self.assertRaises(ValueError):pf.frozen_inputs(self.schedule)

    def test_altered_manifest_refused(self):
        victim=self.schedule/'manifest_001.json'
        original=victim.read_bytes()
        try:
            victim.write_bytes(original+b'\n')
            with self.assertRaises(ValueError):pf.frozen_inputs(self.schedule)
        finally:victim.write_bytes(original)

    def test_exact_607_refuses_partial_budget(self):
        with self.assertRaisesRegex(ValueError,'38 batches'):
            self._partial()

    def _partial(self):
        schedule,_,_,_=sched.make_schedule(self.plan,seed=72311,budget=16)
        with patch.object(pf,'inspect_schedule',return_value=(schedule,self.plan,[self.schedule/'manifest_001.json'])):
            return pf.frozen_inputs(self.schedule,require_607=True)

    def test_receipt_rejects_partial_batch_and_stale_source(self):
        frozen,manifests,_=pf.frozen_inputs(self.schedule,require_607=True)
        out=self.root/'receipt_test'
        out.mkdir(exist_ok=True)
        rows=[]
        for p in manifests:
            transcript=out/f'{p.stem}_PRIVATE.log'
            transcript.write_text('REVIEWED OFFLINE\n')
            rows.append({'name':p.name,'manifest_sha256':sched.digest(p),
                'verified_cases':len(json.loads(p.read_text())['cases']),
                'returncode':0,'gate':'READY_OFFLINE',
                'transcript_sha256':sched.digest(transcript)})
        receipt={'kind':pf.KIND,'status':'COMPLETE_OFFLINE_EXECUTOR_PREFLIGHT',
                 'frozen_inputs':frozen,'batches':rows}
        target=out/'preflight_summary.json'
        pf.atomic_json(target,receipt)
        self.assertEqual(pf.validate_receipt(self.schedule,target,require_607=True)['verified_candidates'],607)
        rows[0]['verified_cases']-=1
        pf.atomic_json(target,receipt)
        with self.assertRaises(ValueError):pf.validate_receipt(self.schedule,target)
        rows[0]['verified_cases']+=1
        pf.atomic_json(target,receipt)
        with patch.object(pf,'source_fingerprint',return_value='stale_source'):
            with self.assertRaisesRegex(ValueError,'stale'):pf.validate_receipt(self.schedule,target)
        (out/'manifest_008_PRIVATE.log').write_text('tampered')
        with self.assertRaisesRegex(ValueError,'transcript'):pf.validate_receipt(self.schedule,target)


class OfflineExecutorParsing(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.manifest=self.root/'manifest_001.json'
        self.manifest.write_text(json.dumps({'schema_version':2,'cases':[{'kind':'original_state_early','state_seed_index_1_based':2}]}))
        self.plan=self.root/'plan';self.plan.mkdir()
        self.source={'schedule_dir':str(self.root),'source_fingerprint':'x','selected_candidates':1,'batches':1,
                     'manifest_sha256':{self.manifest.name:sched.digest(self.manifest)}}
        self.fake_output='STAGE 3.3.8 BSFUZZER INTEGRATED PASSKEY EXECUTION\n'+json.dumps({
            'manifest_sha256':sched.digest(self.manifest),'case_count':1,
            'cases':[{'status':'READY_OFFLINE_ONLY'}]})+\
            '\nGATE: READY OFFLINE (NO BLUETOOTH / NO LLM / NO MUTATION SEND)\n'
        self.freeze=patch.object(pf,'frozen_inputs',return_value=(self.source,[self.manifest],self.plan))
        self.freeze.start();self.addCleanup(self.freeze.stop)

    def test_fail_closed_on_mismatched_count_or_gate(self):
        self.assertEqual(pf.extract_gate(self.fake_output,case_count=1,manifest_sha=sched.digest(self.manifest)),'READY_OFFLINE')
        with self.assertRaises(ValueError):pf.extract_gate(self.fake_output,case_count=2,manifest_sha=sched.digest(self.manifest))
        with self.assertRaises(ValueError):pf.extract_gate(self.fake_output.replace('GATE: READY OFFLINE','GATE: NOT READY OFFLINE'),case_count=1,manifest_sha=sched.digest(self.manifest))
        with self.assertRaises(ValueError):pf.extract_gate(self.fake_output.replace('READY_OFFLINE_ONLY','BLOCKED'),case_count=1,manifest_sha=sched.digest(self.manifest))

    def test_real_plan_route_invoked_without_live_or_radio(self):
        out=self.root/'new_out'
        result=subprocess.CompletedProcess(args=[],returncode=0,stdout=self.fake_output)
        with patch.object(pf.subprocess,'run',return_value=result) as mock_run:
            receipt=pf.run_all(self.root,out,timeout_per_batch=60,require_607=False)
            self.assertEqual(json.loads(receipt.read_text())['status'],'COMPLETE_OFFLINE_EXECUTOR_PREFLIGHT')
            cmd=mock_run.call_args.args[0]
            self.assertIn('--plan',cmd);self.assertNotIn('--live',cmd)
            self.assertNotIn('--ack-live-campaign',cmd)
        self.assertEqual(pf.validate_receipt(self.root,receipt)['verified_candidates'],1)

    def test_failure_stops_before_next_case_and_never_retries(self):
        out=self.root/'failure'
        with patch.object(pf.subprocess,'run',return_value=subprocess.CompletedProcess([],2,'GATE: STOP')) as mock_run:
            receipt=pf.run_all(self.root,out,timeout_per_batch=60,require_607=False)
        self.assertEqual(mock_run.call_count,1)
        self.assertEqual(json.loads(receipt.read_text())['status'],'STOPPED_PREFLIGHT_FAILURE')
        with self.assertRaisesRegex(ValueError,'Failed batch'):
            pf.run_all(self.root,out,timeout_per_batch=60,require_607=False,resume=True)

    def test_completed_receipt_supports_read_only_resume(self):
        out=self.root/'complete'
        with patch.object(pf.subprocess,'run',return_value=subprocess.CompletedProcess([],0,self.fake_output)):
            receipt=pf.run_all(self.root,out,timeout_per_batch=60,require_607=False)
        with patch.object(pf.subprocess,'run',side_effect=AssertionError('duplicate work not allowed')):
            again=pf.run_all(self.root,out,timeout_per_batch=60,require_607=False,resume=True)
        self.assertEqual(receipt,again)

    def test_batch_runner_accepts_verified_receipt_only_offline(self):
        schedule={'seed':72311,'case_budget':1,'batch_count':1,'reference_model':sched.MODEL_ID}
        with patch.object(batch,'inspect_schedule',return_value=(schedule,self.plan,[self.manifest])),\
             patch.object(pf,'validate_receipt',return_value={'receipt_sha256':'ok','verified_candidates':1}):
            self.assertEqual(batch.main(['--schedule-dir',str(self.root),'--mode','plan',
                '--evidence-mode','serial_file','--max-runtime-seconds','900',
                '--preflight-report',str(self.root/'fake_receipt.json')]),0)
        with patch.object(batch,'inspect_schedule',return_value=(schedule,self.plan,[self.manifest])),\
             patch.object(pf,'validate_receipt',side_effect=ValueError('stale')):
            self.assertEqual(batch.main(['--schedule-dir',str(self.root),'--mode','plan',
                '--evidence-mode','host_only','--max-runtime-seconds','900',
                '--preflight-report',str(self.root/'fake_receipt.json')]),2)

if __name__=='__main__':unittest.main()

class TestFiveSeedMatrix(unittest.TestCase):
    def test_budget_policy_rejects_implicit_or_outside_inventory(self):
        from scripts.stage3312_experiment_matrix import make_matrix
        with tempfile.TemporaryDirectory() as t:
            dest=Path(t)/'matrix'
            with self.assertRaisesRegex(ValueError,'1..607'):
                make_matrix('/nonexistent',dest,case_budget=608,runtime_seconds=900)
            with self.assertRaisesRegex(ValueError,'1..18000'):
                make_matrix('/nonexistent',dest,case_budget=16,runtime_seconds=0)
            self.assertFalse(dest.exists())

    def test_five_identical_budgets_without_ble(self):
        from scripts.stage3312_experiment_matrix import make_matrix
        import contextlib,io
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            orig=os.environ.copy()
            try:
                xml=planner.ROOT/'data/sem_seed/merged_augmented.xml'
                os.environ['BSFUZZ_XML_PATH']=str(xml.resolve())
                os.environ['BSFUZZ_XML_SHA256']=pf.EXPECTED_XML_SHA
                plan=planner.run(out=root/'plan',xml_override=xml)
                with contextlib.redirect_stdout(io.StringIO()):
                    result=make_matrix(plan,root/'matrix',case_budget=4,runtime_seconds=300)
                data=json.loads(result.read_text())
                self.assertEqual(data['fixed_seeds'],list(sched.FIXED_SEEDS))
                self.assertEqual(len(data['schedules']),5)
                self.assertEqual({r['case_budget'] for r in data['schedules']},{4})
                self.assertEqual({r['runtime_budget_seconds'] for r in data['schedules']},{300})
                self.assertFalse(data['matched_JW_case_time_budgets_verified'])
                self.assertEqual(data['original_state_sequences_blocked_from_authenticated_replay'],260)
                self.assertFalse(data['final_comparative_coverage_valid'])
            finally:
                os.environ.clear();os.environ.update(orig)
