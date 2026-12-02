"""Offline accounting review tests; no radio, LLM or source modification."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import review_stage338b_campaign as review

class ReviewerTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.d=Path(self.tmp.name)
  self.case={'kind':'original_state_early','state_seed_index_1_based':91}
  self.manifest={'schema_version':2,'cases':[self.case]}
  self.snapshot={'kind':'stage338b_original_Fuzz_Session_fuzz_passkey_campaign',
          'dispatcher':'Fuzz_Session.fuzz','manifest_path':str(self.d/'missing.json'),
          'manifest_sha256':'a'*64,'manifest':self.manifest}
  self.summary={'manifest_sha256':'a'*64,'fuzz_session_invoked':True,'total_requested':1,
          'cases_started':1,'cases_host_pass':1,'cases_device_identity_correlated':1,
          'not_started':0,'stopped':False,'stop_reason':None,'coverage':'NOT_COMPUTED',
          'spec_verdict':'NOT_EVALUATED','air_delivery':'NOT_PROVEN'}
  self.events=[{'case_number':1,'status':'started','selected_case':self.case},
          {'case_number':1,'status':'host_pass_device_evidence_pending'},
          {'case_number':1,'status':'host_pass_esp32_identity_correlated',
           'device_identity_evidence':{'event_kind':'controller_cleanup_only',
               'device_log_verified_by':'operator_pasted_line_not_independent_file_capture'},
           'review':{'host_mechanism':'PASS','device_address_correlation':'MATCH'}}]
  self.write()
 def write(self):
  (self.d/'manifest_snapshot.json').write_text(json.dumps(self.snapshot))
  (self.d/'summary.json').write_text(json.dumps(self.summary))
  (self.d/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in self.events))
 def test_complete_accounts_for_only_manual_identity_not_auth_or_rf(self):
  r=review.evaluate(self.d)
  self.assertEqual(r['gate'],'ACCOUNTING_VALID_COMPLETE_HOST_AND_MANUAL_ESP32_IDENTITY')
  self.assertEqual(r['cases'][0]['ESP32_event_kind'],'controller_cleanup_only')
  self.assertEqual(r['coverage'],'NOT_COMPUTED')
 def test_stopped_campaign_keeps_not_started(self):
  self.summary.update(cases_started=0,cases_host_pass=0,cases_device_identity_correlated=0,not_started=1,
                      stopped=True,stop_reason='failed')
  self.events=[{'case_number':1,'status':'STOP','failure_reason':'failed'}]
  self.write()
  with self.assertRaises(ValueError): review.evaluate(self.d) # no start before STOP = inconsistent
 def test_tampered_counters_fail(self):
  self.summary['cases_host_pass']=0;self.write()
  with self.assertRaises(ValueError):review.evaluate(self.d)
 def test_fabricated_rf_claim_fails(self):
  self.summary['air_delivery']='PROVEN';self.write()
  with self.assertRaises(ValueError):review.evaluate(self.d)
 def test_bad_manual_evidence_disallowed(self):
  self.events[-1]['device_identity_evidence']['event_kind']='pairing_success'
  self.write()
  with self.assertRaises(ValueError):review.evaluate(self.d)
 def test_manifest_case_order_tampering_disallowed(self):
  self.events[0]['selected_case']={'kind':'original_state_early','state_seed_index_1_based':92}
  self.write()
  with self.assertRaises(ValueError):review.evaluate(self.d)
if __name__=='__main__':unittest.main()
