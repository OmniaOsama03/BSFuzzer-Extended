"""Stage 3.3.8: real entrypoint, original mutation mapping, and stop gates.

All tests are OFFLINE. The simulated case-runner tests do NOT call NRF52Dongle.
"""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
import run_stage338_integrated as integ
import audit_stage338_inventory as inv
import plan_stage33_mutations as planner
import review_stage33_execution as reviewer


def example(cases):
    return {'schema_version':2,'cases':cases}


def field(target='request_iocap',index=85,round_num=None,continuation=None):
    obj={'kind':'field','target':target,'seed_index_1_based':index}
    if round_num is not None:obj['round_1_based']=round_num
    if continuation is not None:obj['continuation']=continuation
    return obj


class Stage338ManifestTests(unittest.TestCase):
    def load(self,data):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'selected.json';p.write_text(json.dumps(data))
            return integ.load_manifest(p)

    def test_valid_selected_field_and_state_cases(self):
        _,manifest,digest=self.load(example([field(),
            field('confirm',round_num=20,continuation='one_original_random'),
            {'kind':'original_state_early','state_seed_index_1_based':91}]))
        self.assertEqual(len(manifest['cases']),3)
        self.assertEqual(len(digest),64)

    def test_strict_schema_and_no_implicit_budget(self):
        for data in ({'schema_version':1,'cases':[field()]},
                     {'schema_version':2,'cases':[]},
                     {'schema_version':2,'cases':[field()],'auto_seed':True},
                     {'schema_version':2,'cases':[field()]*17},
                     {'schema_version':True,'cases':[field()]}):
            with self.subTest(data=data):
                with self.assertRaises(integ.IntegrationError):self.load(data)

    def test_no_unsupported_or_unknown_auth_state_mapping(self):
        for case in ({'kind':'original_state_authenticated','state_seed_index_1_based':91,'after_round':15},
                     {'kind':'original_state_early','state_seed_index_1_based':True},
                     {'kind':'original_state_early','state_seed_index_1_based':0},
                     {'kind':'field','target':'arbitrary_ll_header','seed_index_1_based':85},
                     {'kind':'field','target':'confirm','seed_index_1_based':85},
                     {'kind':'field','target':'request_iocap','seed_index_1_based':85,'round_1_based':1},
                     {'kind':'field','target':'confirm','seed_index_1_based':85,'round_1_based':21},
                     {'kind':'field','target':'confirm','seed_index_1_based':85,'round_1_based':False}):
            with self.subTest(case=case):
                with self.assertRaises(integ.IntegrationError):self.load(example([case]))

    def test_no_silent_cryptographic_suffix(self):
        for wrong in (field('random',85,1,'one_original_random'),
                      field('request_authentication',108,continuation='one_original_identity_address'),
                      field('confirm',85,20,continuation='one_original_identity_address'),
                      field('phase3_identity_irk',85,continuation='one_original_random'),
                      field('request_iocap',85,continuation='auto_repair'),
                      {'kind':'field','target':'request_iocap','seed_index_1_based':85,'new_seed_value':'ff'}):
            with self.subTest(case=wrong):
                with self.assertRaises(integ.IntegrationError):self.load(example([wrong]))

    def test_no_seed_padding_renumber_or_substitution(self):
        source,seeds=integ.original_fields()
        verified={'field_rows':[{'selected_packet_key':'pairing_request_pkt',
                                 'seed_index_1_based':85,'round_1_based':None,
                                 'mutation_unmodified':seeds['pairing_request_pkt'][84]}]}
        c,cat=integ.selected_field(field(),verified=verified,seeds=seeds)
        self.assertEqual(c.index,85)
        self.assertEqual(cat[c.name]['original_seed'],seeds['pairing_request_pkt'][84])
        with self.assertRaises(integ.IntegrationError):
            integ.selected_field(field(index=99999),verified=verified,seeds=seeds)
        with self.assertRaises(integ.IntegrationError):
            integ.selected_field(field(index=108),verified=verified,seeds=seeds)
        with self.assertRaises(integ.IntegrationError):
            integ.selected_field(field(),verified={'field_rows':[]},seeds=seeds)

    def test_actual_command_routing_and_followup_optin(self):
        # No Bluetooth is invoked by command_for; only command strings built.
        with tempfile.TemporaryDirectory() as temp_plan, \
             patch.object(integ.reviewer,'inspect',return_value={'field_rows':[]}),\
             patch.object(integ,'selected_field') as selected:
            selected.return_value=(integ.Case('case','confirm',85,20,'','',True),{})
            cmd=integ.command_for(field('confirm',85,20,'one_original_random'),
                   plan_dir=Path(temp_plan),stage_timeout=8,observe_seconds=8)
            self.assertIn('run_stage334_probe.py',cmd[1])
            self.assertEqual(cmd.count('--confirm-followup-random'),1)
            selected.return_value=(integ.Case('case','random',85,20,'','',False),{})
            cmd2=integ.command_for(field('random',85,20),
                   plan_dir=Path(temp_plan),stage_timeout=8,observe_seconds=8)
            self.assertIn('run_stage333_one_mutation.py',cmd2[1])
            selected.return_value=(integ.Case('case','phase3_identity_irk',85,None,'','',False),{})
            cmd3=integ.command_for(field('phase3_identity_irk',85,continuation='one_original_identity_address'),
                   plan_dir=Path(temp_plan),stage_timeout=8,observe_seconds=8)
            self.assertEqual(cmd3.count('--phase3-followup-address'),1)
        cmd4=integ.command_for({'kind':'original_state_early','state_seed_index_1_based':91},
                  plan_dir=Path(temp_plan),stage_timeout=8,observe_seconds=8)
        self.assertIn('run_stage337_state.py',cmd4[1])
        self.assertEqual(cmd4[-1],'8')


class Stage338DeviceLineTests(unittest.TestCase):
    def test_full_application_connection_line(self):
        evidence=integ.parse_esp32_event_line(
            'I (123456) SEC_GATTS_DEMO: Connected, conn_id 0, remote CC:FF:C5:5E:F8:CC')
        self.assertEqual(evidence['device_observed_central_address'],'cc:ff:c5:5e:f8:cc')
        self.assertEqual(evidence['event_kind'],'application_connected')
        self.assertTrue(evidence['application_connection_established'])

    def test_cleanup_is_not_gatt_connection_proof(self):
        evidence=integ.parse_esp32_event_line(
            'W (19696609) BT_BTM: Deleting unpaired device F1:E4:99:AA:8E:DD')
        self.assertEqual(evidence['event_kind'],'controller_cleanup_only')
        self.assertFalse(evidence['application_connection_established'])
        self.assertEqual(evidence['device_observed_central_address'],'f1:e4:99:aa:8e:dd')

    def test_auth_event_and_disconnect_are_accepted_as_individual_evidence(self):
        for line in ('I (200) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr aa:bb:cc:dd:ee:ff',
                     'I (201) SEC_GATTS_DEMO: Disconnected, remote aa:bb:cc:dd:ee:ff, reason 0x22'):
            self.assertEqual(integ.parse_esp32_event_line(line)['device_observed_central_address'],
                             'aa:bb:cc:dd:ee:ff')

    def test_passkey_host_address_alone_and_fake_lines_stop(self):
        for wrong in ('123456','f1:e4:99:aa:8e:dd',
                      'TX ---> remote f1:e4:99:aa:8e:dd',
                      'Connected, remote f1:e4:99:aa:8e:dd',
                      'SEC_GATTS_DEMO: Pairing successfully, auth_mode MITM',
                      '', 'a'*2000):
            with self.subTest(wrong=wrong):
                with self.assertRaises(integ.IntegrationError):
                    integ.parse_esp32_event_line(wrong)


class Stage338ActualPlanning(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.plan_dir=Path(cls.temp.name)/'plan'
        cls.xml_dir=Path(cls.temp.name)/'augmented'
        planner.run(out=cls.plan_dir)
        # Use the reviewed Stage2 helper, not an ad hoc XML mutation.
        from build_metadata_candidate import build_candidate
        cfg=json.loads(planner.CONFIG.read_text())
        provider=cfg['llm']['model_provider']
        seed_path=planner.resolve_config_path(cfg['semfuzz']['field_seed_file_path'],provider)
        build_candidate(
            ROOT/'data/sem_seed/merged.xml',
            ROOT/'data/sem_seed/merged copy.xml',
            seed_path,
            ROOT/'srcs/Test_Seq_Generation/SemFuzz.py',
            cls.xml_dir, secondary_path=ROOT/'data/sem_seed/smp_layer.xml')
        cls.xml_path=cls.xml_dir/'merged_augmented_candidate.xml'
        cls.environ={'BSFUZZ_XML_PATH':str(cls.xml_path),
                     'BSFUZZ_XML_SHA256':planner.digest(cls.xml_path)}

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_full_4149_350_inventory_no_silent_drop(self):
        with patch.dict(os.environ,self.environ):
            summary,fields,states=inv.inventory(self.plan_dir)
        self.assertEqual(summary['total_field_occurrences'],4149)
        self.assertEqual(len(fields),4149)
        self.assertEqual(len(states),350)
        self.assertEqual(summary['total_original_state_seeds'],350)
        self.assertEqual(summary['state_eligible_fresh_link_only'],90)
        self.assertEqual(summary['state_blocked_requires_mapping'],260)
        self.assertEqual(sum(1 for f in fields if f['readiness']=='READY_STATIC'),
                         summary['field_ready_static_only'])
        self.assertFalse(any(f['execution_authorized'] for f in fields))

    def test_actual_preflight_field_round20_and_early_state(self):
        manifest=example([field('request_iocap',85),field('confirm',85,20,'one_original_random'),
                        {'kind':'original_state_early','state_seed_index_1_based':91}])
        with patch.dict(os.environ,self.environ):
            result=integ.preflight_manifest(manifest,self.plan_dir)
        self.assertEqual(len(result),3)
        self.assertEqual({x['status'] for x in result},{'READY_OFFLINE_ONLY'})
        self.assertEqual(result[1]['round'],20)
        self.assertEqual(result[2]['coverage'],'AUTHENTICATED_PASSKEY_NOT_ESTABLISHED')

    def test_unsupported_original_state_is_explicitly_blocked(self):
        manifest=example([{'kind':'original_state_early','state_seed_index_1_based':3}])
        with patch.dict(os.environ,self.environ):
            with self.assertRaisesRegex(ValueError, 'requires_'):
                integ.preflight_manifest(manifest,self.plan_dir)

    def test_no_default_merged_xml_fallback(self):
        manifest=example([field('confirm',85,20)])
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaisesRegex(Exception,'XML|metadata|precheck|override'):
                integ.preflight_manifest(manifest,self.plan_dir)

    def test_wrong_xml_hash_is_rejected(self):
        env={**self.environ,'BSFUZZ_XML_SHA256':'0'*64}
        with patch.dict(os.environ,env):
            with self.assertRaises(Exception):
                integ.preflight_manifest(example([field('request_iocap',85)]),self.plan_dir)

    def test_original_fuzzer_entrypoint_routes_before_radio_and_llm(self):
        manifest_path=Path(self.temp.name)/'manifest.json'
        manifest_path.write_text(json.dumps(example([field('request_iocap',85)])))
        cmd=[sys.executable,str(ROOT/'srcs/ble_fuzzing.py'),'--passkey-integrated','--plan',
             '--manifest',str(manifest_path),'--plan-dir',str(self.plan_dir),'--max-cases','1']
        env={**os.environ,**self.environ}
        output=subprocess.run(cmd,cwd=str(ROOT),env=env,text=True,capture_output=True,timeout=45)
        self.assertEqual(output.returncode,0,output.stdout[-1500:]+output.stderr[-1500:])
        self.assertIn('GATE: READY OFFLINE',output.stdout)
        self.assertNotIn('NRF52Dongle',output.stdout)
        self.assertNotIn('Discovering',output.stdout)

    def test_justworks_source_core_untouched_and_legacy_guard_before_driver(self):
        source=(ROOT/'srcs/ble_fuzzing.py').read_text()
        self.assertLess(source.index("if pairing_type == 'sc_passkey':"),
                        source.index('driver = NRF52Dongle('))
        self.assertLess(source.index("if '--passkey-integrated'"),
                        source.index('from BSFuzz.srcs.Send_Packet.Bluetooth_SUL'))
        sem=(ROOT/'srcs/Test_Seq_Generation/SemFuzz.py').read_text()
        self.assertIn('self.base_sc = ["ll_version_ind_pkt","ll_feature_req_pkt","ll_length_req_pkt","smp_pairing_request_pkt",]',sem)
        self.assertNotIn('passkey_state_mutations_pending_stage3_3',sem)
        self.assertIn('return self._fuzz_integrated_passkey(campaign)',sem)


class Stage338CampaignFailClosed(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home=Path(self.temp.name)
        (self.home/'bsfuzzer_verification').mkdir()
        self.plan=self.home/'plan';self.plan.mkdir()
        (self.plan/'summary.json').write_text('{}')
        self.probe_dir=self.home/'bsfuzzer_verification'/'probe_run';self.probe_dir.mkdir()
        self.probe=self.probe_dir/'probe_result.json';self.probe.write_text('{}')

    def fake_case(self):return {'kind':'original_state_early','state_seed_index_1_based':91}

    def calls(self, *, answers, return_codes=None):
        count=[0]
        def mocked_run(cmd,log):
            count[0]+=1
            return (return_codes or [0] * 100)[count[0]-1],self.probe
        answer=iter(answers)
        def human(_):return next(answer)
        def host(_,esp32_address=None):
            if esp32_address is None:return {'host_mechanism':'PASS'}
            return {'host_mechanism':'PASS','device_address_correlation':'MATCH'}
        with patch.dict(os.environ,{'HOME':str(self.home)}),\
             patch.object(integ,'command_for',return_value=['python','dummy']),\
             patch.object(integ,'review_state_run',side_effect=host),\
             patch.object(integ,'review_one',return_value={'host_mechanism':'PASS','device_address_correlation':'MATCH'}):
            rc=integ.run_live(example([self.fake_case(),self.fake_case()]),
                manifest_path=self.home/'manifest.json',manifest_sha='a'*64,
                plan_dir=self.plan,checked=[],stage_timeout=8,observe_seconds=2,
                child_runner=mocked_run,response_input=human)
        campaigns=list((self.home/'bsfuzzer_verification').glob('stage338_integrated_*'))
        self.assertEqual(len(campaigns),1)
        summary=json.loads((campaigns[0]/'summary.json').read_text())
        events=[json.loads(t) for t in (campaigns[0]/'events.jsonl').read_text().splitlines()]
        return rc,summary,events,count[0]

    def test_bad_esp32_address_stops_without_second_transmission(self):
        rc,summary,events,calls=self.calls(answers=['123456'])
        self.assertEqual(rc,2)
        self.assertEqual(calls,1)
        self.assertEqual(summary['not_started'],1)
        self.assertEqual(summary['cases_host_pass'],1)
        self.assertEqual(summary['cases_device_identity_correlated'],0)
        self.assertTrue(summary['stopped'])
        self.assertIn('Unrecognized',summary['stop_reason'])

    def test_propagated_send_failure_stops_next_case(self):
        rc,summary,events,calls=self.calls(answers=[],return_codes=[2])
        self.assertEqual(rc,2)
        self.assertEqual(calls,1)
        self.assertEqual(summary['cases_host_pass'],0)
        self.assertEqual(summary['not_started'],1)

    def test_two_cases_with_full_independent_monitor_lines_complete(self):
        lines=['I (101) SEC_GATTS_DEMO: Connected, conn_id 0, remote 11:22:33:44:55:66',
               'W (102) BT_BTM: Deleting unpaired device 22:33:44:55:66:77']
        rc,summary,events,calls=self.calls(answers=lines)
        self.assertEqual(rc,0)
        self.assertEqual(calls,2)
        self.assertEqual(summary['cases_host_pass'],2)
        self.assertEqual(summary['cases_device_identity_correlated'],2)
        self.assertFalse(summary['stopped'])
        types=[e['device_identity_evidence']['event_kind'] for e in events if e.get('status')=='host_pass_device_identity_correlated']
        self.assertEqual(types,['application_connected','controller_cleanup_only'])
        self.assertEqual(summary['coverage'],'NOT_COMPUTED')
        self.assertEqual(summary['spec_verdict'],'NOT_EVALUATED')


if __name__=='__main__':unittest.main()
