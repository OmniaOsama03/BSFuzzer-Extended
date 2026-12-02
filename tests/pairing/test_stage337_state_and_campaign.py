"""Offline Stage 3.3.7 regressions. NO BLE, no APIs and no new mutations."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts'),str(ROOT/'libs')]
from BSFuzz.srcs.Send_Packet import passkey_state_probe as state
import run_stage337_state as state_cli
import run_stage337_campaign as campaign
import run_stage334_probe as early_cli


class MockPacket:
    def __init__(self, name):self.name=name
    def haslayer(self, layer):
        return ((layer=='BTLE_CTRL' and self.name.startswith('ll_'))
                or (layer=='SM_Hdr' and self.name.startswith('pairing_')))


class MockDriver:
    def __init__(self,fail_at=None):self.sent=[];self.fail_at=fail_at
    def send(self,pkt):
        self.sent.append(pkt.name)
        if self.fail_at==len(self.sent):raise OSError('simulated dongle failure')


class MockSUL:
    def __init__(self,fail_at=None):
        self.passkey_entry=True;self.iat=1;self.calls=[]
        self.driver=MockDriver(fail_at)
        self.packet_construction=types.SimpleNamespace(
            encrypted=False,ll_enc=types.SimpleNamespace(ll_encryption=False))
    def pre(self):self.calls.append('pre')
    def get_packet(self,name):self.calls.append(name);return MockPacket(name)


def fake_raw(pkt):return ('BLE:'+pkt.name).encode()


def no_device_observation(*_a,**_kw):
    return {'outcome':'no_matching_link_response_observed'}


class TestStateOriginalSeed(unittest.TestCase):
    def test_exact_original_data_contains_350_seeds_and_no_auto_rewriting(self):
        seeds=json.loads((ROOT/'data/sem_seed/grok/state_seed_sc_parsed.json').read_text())
        self.assertEqual(len(seeds),350)
        eligible=[];blocked=[]
        for i,seed in enumerate(seeds,1):
            try:state.validate_path(seed['path']);eligible.append(i)
            except state.StateProbeError as exc:blocked.append((i,exc.reason))
        self.assertEqual(len(eligible),90)
        self.assertEqual(len(blocked),260)
        self.assertIn(91,eligible)
        self.assertTrue(all(seeds[i-1]['path'] for i in eligible))
    def test_original_early_smp_state_seeds_can_be_selected_without_added_rounds(self):
        seeds=json.loads((ROOT/'data/sem_seed/grok/state_seed_sc_parsed.json').read_text())
        for n in (23,78,88,231,232,234,271):
            with self.subTest(seed=n):
                tokens=state.validate_path(seeds[n-1]['path'])
                self.assertEqual(','.join(tokens),seeds[n-1]['path'])
    def test_block_cryptographic_and_encrypted_state_paths(self):
        for path in ('smp_pairing_confirm_pkt','smp_pairing_random_pkt',
                     'smp_pairing_dhkey_check_pkt',
                     'll_enc_req_pkt','smp_identity_information_pkt',
                     'll_feature_req_pkt,ll_enc_rsp_pkt',
                     'll_feature_req_pkt,ll_connection_update_ind_pkt,ll_length_req_pkt'):
            with self.subTest(path=path),self.assertRaises(state.StateProbeError):
                state.validate_path(path)
    def test_reject_unknown_nonoriginal_tokens_invalid_lengths_and_dangerous_suffix(self):
        for p in ('','ll_terminate_ind_pkt,ll_feature_req_pkt',
                  'll_channel_map_req_pkt,ll_length_req_pkt',
                  'smp_pairing_failed_pkt,ll_ping_req_pkt',
                  'smp_pairing_request_pkt,evil',
                  'll_completely_unknown_pkt',
                  ',ll_feature_req_pkt'):
            with self.subTest(path=p),self.assertRaises(state.StateProbeError):
                state.validate_path(p)
        with self.assertRaises(state.StateProbeError):
            state.validate_path('ll_feature_req_pkt,'*21 + 'll_ping_req_pkt')
    def test_send_all_original_tokens_once_preserve_exact_order_and_no_suffix(self):
        sul=MockSUL()
        names=('ll_feature_req_pkt','smp_pairing_request_pkt')
        with patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
                                    'scapy.compat':types.SimpleNamespace(raw=fake_raw)}):
            r=state.execute_state_path(sul,names,observation_seconds=.01,
                observer=lambda *_a,**_kw:{'outcome':'LL_FEATURE_RSP_observed'})
        self.assertEqual(r['status'],'all_original_tokens_sent_host_only')
        self.assertEqual(r['sent_step_count'],2)
        self.assertEqual(sul.driver.sent,['ll_feature_req_pkt','pairing_request_pkt'])
        self.assertEqual(sul.calls,['pre','ll_feature_req_pkt','pairing_request_pkt'])
        self.assertTrue(r['no_canonical_prefix_or_suffix_inserted'])
        self.assertEqual(r['air_delivery'],'not_proven')
        self.assertEqual(r['spec_validation'],'not_evaluated')
    def test_silence_before_second_step_stops_by_default(self):
        sul=MockSUL()
        with patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
                                    'scapy.compat':types.SimpleNamespace(raw=fake_raw)}):
            r=state.execute_state_path(sul,('ll_feature_req_pkt','ll_length_req_pkt'),
                                       observation_seconds=.01,observer=no_device_observation)
        self.assertEqual(sul.driver.sent,['ll_feature_req_pkt'])
        self.assertEqual(r['status'],'stopped_on_uncertain_link_state')
        self.assertEqual(r['unsent_suffix'],['ll_length_req_pkt'])
    def test_peer_reject_after_final_token_counts_completed_host_path_not_spec_failure(self):
        sul=MockSUL()
        with patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
                                    'scapy.compat':types.SimpleNamespace(raw=fake_raw)}):
            result=state.execute_state_path(sul,('ll_feature_rsp_pkt',),
                observation_seconds=.01,
                observer=lambda *_a,**_kw:{'outcome':'peer_pairing_failed_observed'})
        self.assertEqual(result['status'],'all_original_tokens_sent_host_only')
        self.assertEqual(result['stop_reason'],'peer_pairing_failed_observed')
        self.assertEqual(result['sent_step_count'],1)
        self.assertEqual(result['unsent_suffix'],[])
        self.assertEqual(result['spec_validation'],'not_evaluated')

    def test_peer_failed_stops_before_suffix(self):
        sul=MockSUL()
        with patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
                                    'scapy.compat':types.SimpleNamespace(raw=fake_raw)}):
            r=state.execute_state_path(sul,('smp_pairing_request_pkt','ll_feature_req_pkt'),
                    observation_seconds=.01,
                    observer=lambda *_a,**_kw:{'outcome':'peer_pairing_failed_observed'})
        self.assertEqual(r['status'],'stopped_on_peer_termination_or_pairing_failure')
        self.assertEqual(sul.driver.sent,['pairing_request_pkt'])
    def test_driver_exception_retains_attempt_and_does_not_record_returned(self):
        sul=MockSUL(fail_at=1)
        with patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
                                    'scapy.compat':types.SimpleNamespace(raw=fake_raw)}):
            r=state.execute_state_path(sul,('ll_feature_rsp_pkt',),observation_seconds=.01,
                                       observer=no_device_observation)
        self.assertEqual(r['status'],'not_completed')
        self.assertEqual(r['sent_step_count'],0)
        self.assertTrue(r['steps'][0]['driver_send_attempted'])
        self.assertFalse(r['steps'][0]['driver_send_returned'])
        self.assertEqual(r['unsent_suffix'],['ll_feature_rsp_pkt'])
    def test_wrong_device_identity_never_connects_or_sends(self):
        sul=MockSUL();sul.passkey_entry=False
        with self.assertRaises(state.StateProbeError):
            state.execute_state_path(sul,('ll_ping_req_pkt',),observation_seconds=1,
                                     observer=no_device_observation)
        self.assertEqual(sul.driver.sent,[])
    def test_nonpositive_observation_timeout_rejected_before_connection(self):
        sul=MockSUL()
        with self.assertRaises(state.StateProbeError):
            state.execute_state_path(sul,('ll_ping_req_pkt',),observation_seconds=0,
                                     observer=no_device_observation)
        self.assertEqual(sul.calls,[])


class TestCampaignManifest(unittest.TestCase):
    def make_manifest(self,cases):
        path=Path(self.temp.name)/'cases.json'
        path.write_text(json.dumps({'schema_version':1,'cases':cases}))
        return path
    def setUp(self):self.temp=tempfile.TemporaryDirectory()
    def tearDown(self):self.temp.cleanup()
    def test_single_case_exact_reviewed_name_and_sha(self):
        p=self.make_manifest([{'field_case':'request_iocap'}])
        path,data,digest=campaign.reviewed_manifest(p)
        self.assertEqual(len(data['cases']),1)
        self.assertEqual(len(digest),64)
    def test_mixed_manifest_original_state_and_field(self):
        p=self.make_manifest([{'field_case':'public_key_y'},
                              {'state_seed_index_1_based':91}])
        _p,data,_sha=campaign.reviewed_manifest(p)
        self.assertEqual(len(data['cases']),2)
    def test_phase3_followup_must_be_explicit_and_only_for_phase3(self):
        p=self.make_manifest([{'field_case':'phase3_irk','followup_identity_address':True}])
        _path, data, _hash=campaign.reviewed_manifest(p)
        self.assertTrue(data['cases'][0]['followup_identity_address'])
        for item in ({'field_case':'phase3_irk','followup_identity_address':False},
                     {'field_case':'request_iocap','followup_identity_address':True},
                     {'field_case':'phase3_irk','followup_identity_address':'true'}):
            with self.subTest(item=item),self.assertRaises(campaign.CampaignError):
                campaign.reviewed_manifest(self.make_manifest([item]))

    def test_phase3_followup_preflight_checks_real_optin_cli(self):
        with (patch.object(campaign,'preflight_one',return_value={'status':'READY_OFFLINE_ONLY'}),
              patch.object(campaign,'args_for',return_value=['python','runner.py','--plan']),
              patch.object(campaign.subprocess,'run',return_value=types.SimpleNamespace(
                  returncode=0,stdout='"phase3_followup_address_enabled": true\n"active_xml_precheck": "ready"')) as call):
            r=campaign.preflight_cases({'cases':[{'field_case':'phase3_irk',
               'followup_identity_address':True}]},plan_dir=Path('/plan'))
        self.assertTrue(r[0]['approved_phase3_identity_address_followup'])
        self.assertEqual(call.call_args.args[0][-1],'--phase3-followup-address')

    def test_phase3_followup_preflight_rejects_missing_active_flag(self):
        with (patch.object(campaign,'preflight_one',return_value={'status':'READY_OFFLINE_ONLY'}),
              patch.object(campaign,'args_for',return_value=['python','runner.py','--plan']),
              patch.object(campaign.subprocess,'run',return_value=types.SimpleNamespace(
                  returncode=0,stdout='"active_xml_precheck": "ready"'))):
            with self.assertRaises(campaign.CampaignError):
                campaign.preflight_cases({'cases':[{'field_case':'phase3_irk',
                    'followup_identity_address':True}]},plan_dir=Path('/plan'))

    def test_phase3_followup_result_verified_by_dedicated_gate(self):
        with patch.object(campaign,'review_phase3_followup',return_value={
            'host_mechanism':'PASS','device_address_correlation':'MATCH'}) as call:
            result=campaign._review_result({'field_case':'phase3_irk',
                'followup_identity_address':True},Path('/plan'),
                Path('/tmp/safe_run/probe_result.json'),'c0:11:22:33:44:55')
        self.assertEqual(result['host_mechanism'],'PASS')
        self.assertEqual(call.call_args.kwargs['esp32_address'],'c0:11:22:33:44:55')

    def test_bad_manifest_rejected_without_radio(self):
        bad=([{'field_case':'not_a_case'}],
             [{'field_case':'request_iocap','state_seed_index_1_based':91}],
             [{'state_seed_index_1_based':'91'}], [],[{'field_case':'request_iocap'}]*11)
        for cases in bad:
            with self.subTest(cases=cases),self.assertRaises(ValueError):
                campaign.reviewed_manifest(self.make_manifest(cases))
    def test_manifest_explicit_limit_refuses_silent_truncation(self):
        p=self.make_manifest([{'field_case':'request_iocap'},
                              {'field_case':'public_key_x'}])
        with patch.object(campaign,'preflight_cases',return_value=[{},{}]):
            result=campaign.main(['--plan','--manifest',str(p),
                '--plan-dir',str(self.temp.name)])
        self.assertEqual(result,2)
    def test_offline_plan_is_nonexecuting_and_requires_all_cases_to_preflight(self):
        p=self.make_manifest([{'field_case':'request_iocap'},
                              {'state_seed_index_1_based':91}])
        with (patch.object(campaign,'preflight_cases',return_value=[
             {'status':'READY_OFFLINE_ONLY'}, {'status':'READY_OFFLINE_ONLY'}]) as pre,
             patch.object(campaign,'_run_case',side_effect=AssertionError('NO BLE'))):
            result=campaign.main(['--plan','--manifest',str(p),
                '--plan-dir',str(self.temp.name),'--max-cases','2'])
        self.assertEqual(result,0)
        pre.assert_called_once()
    def test_preflight_error_prevents_any_run(self):
        p=self.make_manifest([{'field_case':'request_iocap'}])
        with (patch.object(campaign,'preflight_cases',side_effect=ValueError('fail')),
             patch.object(campaign,'_run_case',side_effect=AssertionError('NO BLE'))):
            result=campaign.main(['--plan','--manifest',str(p),
                '--plan-dir',str(self.temp.name)])
        self.assertEqual(result,2)
    def test_campaign_state_gate_propagates_verifier_source_rejection(self):
        with patch.object(campaign,'review_state_run',side_effect=ValueError('original state source drift')):
            with self.assertRaises(ValueError):
                campaign._review_result({'state_seed_index_1_based':91},'/plan',
                    Path(self.temp.name)/'probe_result.json','00:11:22:33:44:55')
    def test_campaign_state_gate_accepts_only_independently_correlated_review(self):
        with patch.object(campaign,'review_state_run',return_value={
             'host_mechanism':'PASS','device_address_correlation':'PENDING'}):
            with self.assertRaises(campaign.CampaignError):
                campaign._review_result({'state_seed_index_1_based':91},'/plan',
                    Path(self.temp.name)/'probe_result.json','00:11:22:33:44:55')
    def test_campaign_stops_before_second_case_when_first_review_fails(self):
        manifest=self.make_manifest([{'state_seed_index_1_based':91},
                                     {'state_seed_index_1_based':91}])
        fake_saved=Path(self.temp.name)/'run'/'probe_result.json'
        fake_saved.parent.mkdir()
        fake_saved.write_text('{}')
        with (patch.object(campaign,'preflight_cases',return_value=[
                {'status':'READY_OFFLINE_ONLY'},{'status':'READY_OFFLINE_ONLY'}]),
              patch.object(campaign,'_run_case',return_value=(0,fake_saved)) as executor,
              patch.object(campaign,'_review_result',side_effect=ValueError('ESP32 mismatch')),
              patch.object(campaign,'input',return_value='c0:11:22:33:44:55',create=True),
              patch.object(Path,'home',return_value=Path(self.temp.name))):
            outcome=campaign.main(['--live','--ack-live-campaign','--ack-multiple-cases',
                                  '--manifest',str(manifest),'--max-cases','2',
                                  '--plan-dir',str(self.temp.name)])
        self.assertEqual(outcome,2)
        self.assertEqual(executor.call_count,1,'Second mutation MUST NOT be sent')
        events=list(Path(self.temp.name).glob('bsfuzzer_verification/stage337_campaign_*/events.jsonl'))
        self.assertEqual(len(events),1)
        report=[json.loads(row) for row in events[0].read_text().splitlines()]
        self.assertEqual(report[-1]['status'],'stopped_no_further_cases')

    def test_missing_result_marker_is_fatal_not_wrong_latest_result(self):
        with patch.object(campaign.subprocess,'Popen') as P:
            process=P.return_value
            process.stdout=__import__('io').BytesIO(b'Nothing but a misleading prior result\n')
            process.wait.return_value=0
            with self.assertRaises(campaign.CampaignError):
                campaign._run_case(['echo','test'],Path(self.temp.name)/'log.txt')


if __name__=='__main__':unittest.main()
