"""Stage3311 offline safety and accounting tests; no BLE, dongle or ESP32."""
from __future__ import annotations
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts.run_stage339_batches import bounded_child
from scripts import review_stage3311_state_scope as scope


class TestMonotonicBatchDeadline(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out=Path(tmp.name)/'PRIVATE.log'

    @unittest.skipUnless(os.name=='posix','Requires process groups')
    def test_successful_batch_and_streamed_log(self):
        r=bounded_child([sys.executable,'-S','-u','-c',"print('COMPLETE',flush=True)"],self.out,
                        deadline=time.monotonic()+4,grace_seconds=.2,echo=False)
        self.assertEqual(r['returncode'],0)
        self.assertTrue(r['started'])
        self.assertFalse(r['timed_out'])
        self.assertIn(b'COMPLETE',self.out.read_bytes())

    @unittest.skipUnless(os.name=='posix','Requires process groups')
    def test_runtime_deadline_kills_blocking_stdout(self):
        started=time.monotonic()
        r=bounded_child([sys.executable,'-S','-u','-c',"import time; print('START',flush=True); time.sleep(10)"],
                        self.out,deadline=time.monotonic()+.25,grace_seconds=.3,echo=False)
        self.assertTrue(r['timed_out'])
        self.assertNotEqual(r['returncode'],0)
        self.assertLess(time.monotonic()-started,3)
        self.assertIn(b'START',self.out.read_bytes())

    @unittest.skipUnless(os.name=='posix','Requires process groups')
    def test_ignores_interrupt_escalates_to_kill(self):
        code="import signal,time; signal.signal(signal.SIGINT,signal.SIG_IGN); print('READY',flush=True); time.sleep(10)"
        started=time.monotonic()
        r=bounded_child([sys.executable,'-S','-u','-c',code],self.out,
                        deadline=time.monotonic()+.35,grace_seconds=.2,echo=False)
        self.assertTrue(r['timed_out'])
        self.assertNotEqual(r['returncode'],0)
        self.assertLess(time.monotonic()-started,3)
        self.assertIn(b'READY',self.out.read_bytes())

    @unittest.skipUnless(os.name=='posix','Requires process groups')
    def test_expired_deadline_does_not_start_batch(self):
        r=bounded_child([sys.executable,'-S','-c','print("NEVER")'],self.out,
                        deadline=time.monotonic()-1,echo=False)
        self.assertFalse(r['started'])
        self.assertTrue(r['timed_out'])
        self.assertFalse(self.out.exists())


class TestStaticStateScope(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.xml=self.root/'metadata.xml';self.xml.write_text('<protocol/>')
        self.plan=self.root/'plan';self.plan.mkdir()
        from scripts.plan_stage33_mutations import digest
        self.sha=digest(self.xml)
        (self.plan/'summary.json').write_text(json.dumps({
            'kind':'stage33_1_read_only_planning_not_execution',
            'xml_path_used':str(self.xml),
            'input_sha256':{str(self.xml):self.sha}}))
        self.fake_inventory={'xml':{'sha256':self.sha}}
        self.fields=[{'readiness':'READY_STATIC'}]*517+[{'readiness':'BLOCKED'}]*3632
        self.field_ready=[{'kind':'field'}]*517
        self.states=[]
        for idx in range(1,351):
            self.states.append({'state_seed_index_1_based':idx,
              'fresh_link_eligible':idx<=90,
              'original_block_reason':None if idx<=90 else 'requires_explicit_verified_state',
              'checkpoint_candidate':'review_only',
              'authenticated_replay_authorized':False,'original_seed_preserved':True})
        self.early=[{'kind':'original_state_early'}]*90
        patches=[patch.object(scope,'select_xml_metadata',return_value=type('Sel',(),{'path':str(self.xml),'sha256':self.sha})()),
                 patch.object(scope,'planned_catalog',return_value=(self.fake_inventory,self.fields,self.states,self.field_ready,self.early))]
        for obj in patches:obj.start();self.addCleanup(obj.stop)

    def test_exact_350_accounted_and_607_static_candidates(self):
        summary,rows=scope.report_scope(self.plan,expected_candidates=607)
        self.assertEqual(len(rows),350)
        self.assertEqual(summary['statically_eligible_candidates_not_executed'],607)
        self.assertEqual(summary['state_blocked_from_authenticated_replay'],260)
        self.assertEqual(summary['authenticated_state_sequences_approved'],0)
        self.assertFalse(summary['all_supported_candidates_actually_executed'])
        self.assertEqual(len({r['state_seed_index_1_based'] for r in rows}),350)

    def test_rejects_mismatched_candidate_expectation(self):
        with self.assertRaisesRegex(ValueError,'Expected 608'):
            scope.report_scope(self.plan,expected_candidates=608)

    def test_rejects_missing_reason_for_blocked_state(self):
        self.states[-1]['original_block_reason']=None
        with self.assertRaisesRegex(ValueError,'without explicit refusal'):
            scope.report_scope(self.plan)

    def test_rejects_unreviewed_authenticated_authorization(self):
        self.states[-1]['authenticated_replay_authorized']=True
        with self.assertRaisesRegex(ValueError,'Authenticated replay'):
            scope.report_scope(self.plan)

    def test_rejects_changed_xml(self):
        self.xml.write_text('CHANGED')
        with self.assertRaisesRegex(ValueError,'missing/modified'):
            scope.report_scope(self.plan)

if __name__=='__main__':unittest.main()


class TestChildEvidenceAfterExit(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.home=Path(t.name)
        self.campaign=self.home/'bsfuzzer_verification'/'stage338b_fuzz_loop_test'
        self.campaign.mkdir(parents=True)
        self.log=self.home/'batch.log'
        self.log.write_text('CAMPAIGN_DIR='+str(self.campaign)+'\n')
        self.review={'evidence_mode':'serial_file','requested':2,'started':2,
            'host_pass':2,'device_identity_correlated':2,'identity_unverified':0,
            'not_started':0,'stopped':False,'gate':'HOST_AND_DEVICE_IDENTITY_PASS'}
        self.patch_home=patch.object(Path,'home',return_value=self.home)
        self.patch_home.start();self.addCleanup(self.patch_home.stop)
        from scripts import run_stage339_batches
        self.batch=run_stage339_batches
        self.patch_review=patch.object(self.batch,'review_unattended',return_value=self.review)
        self.patch_review.start();self.addCleanup(self.patch_review.stop)

    def test_checks_completed_cases_not_exit_code_alone(self):
        result=self.batch.verified_batch_summary(self.log,expected_cases=2,evidence_mode='serial_file',require_device_identity=True)
        self.assertEqual(result['host_pass_cases'],2)
        self.assertEqual(result['device_identity_correlated_cases'],2)

    def test_missing_campaign_path_stops(self):
        self.log.write_text('CHILD EXITED ZERO WITHOUT CAMPAIGN DIR\n')
        with self.assertRaisesRegex(ValueError,'exactly one CAMPAIGN_DIR'):
            self.batch.verified_batch_summary(self.log,expected_cases=2,evidence_mode='serial_file')

    def test_wrong_case_count_stops(self):
        with self.assertRaisesRegex(ValueError,'mode/count'):
            self.batch.verified_batch_summary(self.log,expected_cases=3,evidence_mode='serial_file')

    def test_no_device_identity_never_passes_strict_mode(self):
        self.review['device_identity_correlated']=1
        self.review['identity_unverified']=1
        with self.assertRaisesRegex(ValueError,'Device identity unverified'):
            self.batch.verified_batch_summary(self.log,expected_cases=2,evidence_mode='serial_file',require_device_identity=True)
        result=self.batch.verified_batch_summary(self.log,expected_cases=2,evidence_mode='serial_file',require_device_identity=False)
        self.assertEqual(result['identity_unverified_cases'],1)

    def test_stopped_child_never_counted(self):
        self.review['stopped']=True
        with self.assertRaisesRegex(ValueError,'Incomplete or stopped'):
            self.batch.verified_batch_summary(self.log,expected_cases=2,evidence_mode='serial_file')
