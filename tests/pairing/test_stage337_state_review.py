"""Offline guard tests: original state trace provenance and address matching."""
from __future__ import annotations
import hashlib,json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
import review_stage337_state as review

class TestStateReview(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory()
  self.folder=Path(self.temp.name)
  self.tokens=['ll_feature_rsp_pkt']
  self.source={'original_seed_unmodified':{'path':'ll_feature_rsp_pkt','packet_name':'ll_feature_rsp_pkt'},
               'original_tokens':self.tokens,'source_seed_sha256':'h'*64,
               'source_plan_summary_sha256':'a'*64,
               'source_code_sha256':{
                  'srcs/Send_Packet/passkey_state_probe.py':hashlib.sha256(
                   (ROOT/'srcs/Send_Packet/passkey_state_probe.py').read_bytes()).hexdigest()}}
  self.plan={'kind':'stage337_exact_original_early_state_development_probe',
      'schema_version':1,'source_plan_dir':'/notreal',
      'state_seed_index_1_based':91,**self.source}
  self.result={'kind':'original_state_seed_fresh_connection_exact_path',
      'status':'all_original_tokens_sent_host_only','sent_step_count':1,
      'unsent_suffix':[],'original_tokens':self.tokens,
      'steps':[{'token_index':0,'original_token':self.tokens[0],
                 'driver_send_attempted':True,'driver_send_returned':True,
                 'serialized_sha256':'a'*64,'observation':{'outcome':'unknown'}}],
      'air_delivery':'not_proven','spec_validation':'not_evaluated',
      'no_canonical_prefix_or_suffix_inserted':True,
      'no_authentication_claim':True,
      'central_address_for_esp32_correlation':'c0:11:22:33:44:55'}
  self.save()
 def save(self):
  (self.folder/'plan.json').write_text(json.dumps(self.plan))
  (self.folder/'probe_result.json').write_text(json.dumps(self.result))
 def tearDown(self):self.temp.cleanup()
 def check(self,address=None):
  with patch.object(review,'select_state',return_value=self.source):
   return review.review(self.folder,esp32_address=address)
 def test_host_pass_and_external_address_pending(self):
  r=self.check();self.assertEqual(r['host_mechanism'],'PASS')
  self.assertEqual(r['device_address_correlation'],'PENDING_EXTERNAL_ESP32_LOG')
  self.assertEqual(r['original_passkey_authenticated_state_covered'],'NOT_ESTABLISHED')
 def test_independent_matching_device_address_only(self):
  r=self.check('c0:11:22:33:44:55')
  self.assertEqual(r['device_address_correlation'],'MATCH')
  self.assertEqual(r['device_spec_verdict'],'NOT_EVALUATED')
 def test_wrong_device_address_is_failure(self):
  with self.assertRaises(review.StateReviewError):
   self.check('c0:11:22:33:44:56')
 def test_source_bytes_changed_fail_close(self):
  self.plan['source_code_sha256']['srcs/Send_Packet/passkey_state_probe.py']='0'*64
  self.save()
  with self.assertRaises(review.StateReviewError):self.check()
 def test_reordered_original_tokens_rejected(self):
  self.result['steps'][0]['original_token']='ll_length_req_pkt';self.save()
  with self.assertRaises(review.StateReviewError):self.check()
 def test_unreturned_driver_send_rejected(self):
  self.result['steps'][0]['driver_send_returned']=False;self.save()
  with self.assertRaises(review.StateReviewError):self.check()
 def test_unearned_smp_compliance_rejected(self):
  self.result['spec_validation']='fail';self.save()
  with self.assertRaises(review.StateReviewError):self.check()
 def test_incomplete_state_path_rejected(self):
  self.result['sent_step_count']=0;self.save()
  with self.assertRaises(review.StateReviewError):self.check()

if __name__=='__main__':unittest.main()
