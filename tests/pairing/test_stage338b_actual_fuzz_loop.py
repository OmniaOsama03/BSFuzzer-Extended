"""Real Fuzz_Session.fuzz() Stage 3.3.8b integration; offline (no BLE/LLM).

This AST extraction executes actual class methods from SemFuzz.py, NOT a
hand-written duplicate. Heavy Scapy/LLM/USB imports are intentionally excluded.
The helpers are mocked only at the child-process, probe-review and planning
boundaries. The execution loops and evidence files are genuine.
"""
import ast
import hashlib
import json
import logging
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from scripts import run_stage338_integrated as api


def class_from_real_source():
    source=ROOT/'srcs/Test_Seq_Generation/SemFuzz.py'
    node=next(n for n in ast.parse(source.read_text()).body
              if isinstance(n,ast.ClassDef) and n.name=='Fuzz_Session')
    scope={'Bluetooth_SUL':object,'logging':logging,'json':json,'time':time}
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(source),'exec'),scope)
    return scope['Fuzz_Session']


class TestStage338bFuzzSession(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home=Path(self.tmp.name)
        (self.home/'bsfuzzer_verification').mkdir()
        self.plan=self.home/'plan';self.plan.mkdir()
        (self.plan/'summary.json').write_text('{}')
        self.probe_dir=self.home/'bsfuzzer_verification'/'fake_probe';self.probe_dir.mkdir()
        self.probe=self.probe_dir/'probe_result.json';self.probe.write_text('{}')
        self.manifest={'schema_version':2,'cases':[
            {'kind':'original_state_early','state_seed_index_1_based':91},
            {'kind':'original_state_early','state_seed_index_1_based':91}]}
        self.manifest_path=self.home/'manifest.json'
        self.manifest_path.write_text(json.dumps(self.manifest))
        self.digest=hashlib.sha256(self.manifest_path.read_bytes()).hexdigest()
        self.session=class_from_real_source()(
            sul=None,config_file=None,pairing_type='sc_passkey',passkey_campaign={
                'manifest':self.manifest,'manifest_path':self.manifest_path,
                'manifest_sha':self.digest,'plan_dir':self.plan,
                'checked':[{'status':'READY_OFFLINE_ONLY'}]*2,
                'stage_timeout':8.0,'observe_seconds':2.0})
        self.session.passkey_campaign['response_input'] = lambda _: ('I (42) SEC_GATTS_DEMO: '
            'Connected, conn_id 0, remote 11:22:33:44:55:66')
        self.calls=[]

    def patch_env_and_helpers(self, *, result_codes=(0,0), observations=None):
        self.result_codes=result_codes
        def fake_child(cmd,private_log):
            self.calls.append(tuple(cmd))
            return self.result_codes[len(self.calls)-1],self.probe
        self.session.passkey_campaign['child_runner']=fake_child
        def state_review(_run_dir,esp32_address=None):
            if esp32_address is None:return {'host_mechanism':'PASS'}
            return {'host_mechanism':'PASS','device_address_correlation':'MATCH'}
        return (patch.dict(os.environ,{'HOME':str(self.home),
                    'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6',
                    'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}),
                patch.object(api,'preflight_manifest',return_value=[{'status':'READY_OFFLINE_ONLY'}]*2),
                patch.object(api,'command_for',return_value=['python','fake_probe']),
                patch.object(api,'review_state_run',side_effect=state_review),
                patch.object(api,'review_one',return_value={
                   'host_mechanism':'PASS','device_address_correlation':'MATCH'}))

    def artifacts(self):
        folders=list((self.home/'bsfuzzer_verification').glob('stage338b_fuzz_loop_*'))
        self.assertEqual(len(folders),1)
        folder=folders[0]
        return (json.loads((folder/'summary.json').read_text()),
                [json.loads(x) for x in (folder/'events.jsonl').read_text().splitlines()],
                json.loads((folder/'manifest_snapshot.json').read_text()))

    def test_live_cli_calls_real_fuzz_session_entrypoint_not_old_run_live(self):
        # Inject a stand-in only at the OS-dependent Scapy import boundary;
        # execute the ACTUAL cli.main() and assert it invokes .fuzz().
        import types
        from unittest.mock import Mock
        module=types.ModuleType('BSFuzz.srcs.Test_Seq_Generation.SemFuzz')
        fake_fuzzer=Mock()
        fake_session=Mock()
        fake_session.fuzz.return_value=42
        fake_fuzzer.return_value=fake_session
        module.Fuzz_Session=fake_fuzzer
        env={'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6',
             'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
        args=['--live','--manifest',str(self.manifest_path),'--plan-dir',str(self.plan),
              '--max-cases','2','--ack-live-campaign','--ack-multiple-cases']
        with patch.dict(os.environ,env),\
             patch.dict(sys.modules,{'BSFuzz.srcs.Test_Seq_Generation.SemFuzz':module}),\
             patch.object(api,'preflight_manifest',return_value=[{'status':'READY_OFFLINE_ONLY'}]*2),\
             patch.object(api,'run_live',side_effect=AssertionError('OLD helper used unexpectedly')):
            self.assertEqual(api.main(args),42)
        fake_fuzzer.assert_called_once()
        self.assertIsNone(fake_fuzzer.call_args.kwargs['sul'])
        self.assertEqual(fake_fuzzer.call_args.kwargs['pairing_type'],'sc_passkey')
        fake_session.fuzz.assert_called_once_with()

    def test_constructor_rejects_other_pairing_or_active_sul(self):
        cls=class_from_real_source()
        for kwargs in ({'sul':object(),'pairing_type':'sc_passkey','config_file':None},
                       {'sul':None,'pairing_type':'sc','config_file':None},
                       {'sul':None,'pairing_type':'sc_passkey','config_file':'nonempty'}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                cls(passkey_campaign={},**kwargs)

    def test_actual_fuzz_invocation_drives_both_selected_cases(self):
        a,b,c,d,e=self.patch_env_and_helpers()
        with a,b,c,d,e:
            self.assertEqual(self.session.fuzz(),0)
        summary,events,snapshot=self.artifacts()
        self.assertEqual(len(self.calls),2)
        self.assertEqual(summary['cases_started'],2)
        self.assertEqual(summary['cases_host_pass'],2)
        self.assertEqual(summary['cases_device_identity_correlated'],2)
        self.assertEqual(summary['not_started'],0)
        self.assertTrue(summary['fuzz_session_invoked'])
        self.assertEqual(snapshot['dispatcher'],'Fuzz_Session.fuzz')
        self.assertEqual(snapshot['manifest_sha256'],self.digest)
        self.assertEqual(len([e for e in events if e['status']=='host_pass_esp32_identity_correlated']),2)
        self.assertEqual(summary['spec_verdict'],'NOT_EVALUATED')
        self.assertEqual(summary['air_delivery'],'NOT_PROVEN')

    def test_fuzz_loop_routes_actual_field_then_state_through_original_helpers(self):
        self.manifest['cases'][0]={'kind':'field','target':'request_iocap',
                                   'seed_index_1_based':85}
        self.manifest_path.write_text(json.dumps(self.manifest))
        self.session.passkey_campaign['manifest']=self.manifest
        self.session.passkey_campaign['manifest_sha']=hashlib.sha256(
            self.manifest_path.read_bytes()).hexdigest()
        a,b,c,d,e=self.patch_env_and_helpers()
        def field_host(*_a,**_kw):
            return {'host_mechanism':'PASS'}
        with a,b,patch.object(api,'command_for',side_effect=lambda case,**_kw: [
                 'python','field_probe' if case['kind']=='field' else 'early_state_probe']),d,e,\
             patch.object(api.reviewer,'inspect',return_value={}),\
             patch.object(api,'original_fields',return_value=(None,{})),\
             patch.object(api,'selected_field',return_value=(object(),{})),\
             patch.object(api,'verify_saved_run',side_effect=field_host):
            self.assertEqual(self.session.fuzz(),0)
        self.assertIn('field_probe',self.calls[0])
        self.assertIn('early_state_probe',self.calls[1])
        summary,events,_=self.artifacts()
        self.assertEqual([x['kind'] for x in events if x['status']=='started'],
                         ['field','original_state_early'])
        self.assertEqual(summary['cases_host_pass'],2)

    def test_bad_esp32_evidence_stops_without_transmitting_second_case(self):
        self.session.passkey_campaign['response_input']=lambda _:'123456'
        a,b,c,d,e=self.patch_env_and_helpers()
        with a,b,c,d,e:
            self.assertEqual(self.session.fuzz(),2)
        summary,events,_=self.artifacts()
        self.assertEqual(len(self.calls),1)
        self.assertEqual(summary['cases_host_pass'],1)
        self.assertEqual(summary['cases_device_identity_correlated'],0)
        self.assertEqual(summary['not_started'],1)
        self.assertTrue(summary['stopped'])
        self.assertTrue(any(e['status']=='STOP' for e in events))

    def test_send_failure_stops_next_case(self):
        a,b,c,d,e=self.patch_env_and_helpers(result_codes=(1,0))
        with a,b,c,d,e:
            self.assertEqual(self.session.fuzz(),2)
        summary,events,_=self.artifacts()
        self.assertEqual(len(self.calls),1)
        self.assertEqual(summary['cases_host_pass'],0)
        self.assertEqual(summary['not_started'],1)
        self.assertIn('Probe exited 1',summary['stop_reason'])

    def test_manifest_change_blocks_before_any_radio(self):
        self.manifest_path.write_text(json.dumps({'schema_version':2,'cases':[
            {'kind':'original_state_early','state_seed_index_1_based':92}]}))
        a,b,c,d,e=self.patch_env_and_helpers()
        with a,b,c,d,e,self.assertRaisesRegex(ValueError,'Manifest changed'):
            self.session.fuzz()
        self.assertEqual(len(self.calls),0)

    def test_preflight_changed_blocks_before_any_radio(self):
        a,b,c,d,e=self.patch_env_and_helpers()
        with a,patch.object(api,'preflight_manifest',return_value=[{'status':'MUTATED'}]),c,d,e,\
             self.assertRaisesRegex(ValueError,'Preflight changed'):
            self.session.fuzz()
        self.assertEqual(len(self.calls),0)

    def test_wrong_hardware_environment_blocks_before_any_radio(self):
        a,b,c,d,e=self.patch_env_and_helpers()
        with a,b,c,d,e,patch.dict(os.environ,{'BSFUZZ_PAIRING_TYPE':'sc'}),\
             self.assertRaisesRegex(ValueError,'BSFUZZ_PAIRING_TYPE'):
            self.session.fuzz()
        self.assertEqual(len(self.calls),0)

    def test_default_sc_passkey_never_runs_obsolete_loop(self):
        cls=class_from_real_source()
        obj=cls.__new__(cls)
        obj.pairing_type='sc_passkey'
        with self.assertRaisesRegex(RuntimeError,'integrated manifest'):
            obj.fuzz()

    def test_no_hidden_generation_or_state_reinterpretation(self):
        sem=(ROOT/'srcs/Test_Seq_Generation/SemFuzz.py').read_text()
        api_source=(ROOT/'scripts/run_stage338_integrated.py').read_text()
        self.assertIn('return session.fuzz()',api_source)
        self.assertIn('for position, selected in enumerate(manifest[\'cases\'],1):',sem)
        self.assertIn("'auth_state_mutation': 'NOT_IMPLEMENTED'",sem)
        self.assertIn("'no_crypto_repair': True",sem)
        self.assertNotIn('passkey_state_mutations_pending_stage3_3',sem)


if __name__=='__main__':unittest.main()
