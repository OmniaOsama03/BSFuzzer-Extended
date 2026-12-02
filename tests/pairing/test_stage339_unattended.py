"""Verify no implicit fixed passkey, no manual event in explicit host-only mode."""
import hashlib,json,logging,os
from pathlib import Path
import tempfile,time,unittest
from unittest.mock import patch
from srcs.Send_Packet.passkey_run_policy import provider_from_environment
from scripts import run_stage338_integrated as api
from tests.pairing.test_stage338b_actual_fuzz_loop import class_from_real_source

class TestUnattendedProvider(unittest.TestCase):
    def test_default_still_manual(self):
        self.assertIsNone(provider_from_environment({}))
    def test_six_digit_explicit_fixture_only(self):
        good={'BSFUZZ_STAGE339_UNATTENDED':'1','BSFUZZ_STAGE339_FIXED_PASSKEY':'123456',
              'BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
        self.assertEqual(provider_from_environment(good)(),'123456')
        for k,v in [('BSFUZZ_STAGE339_FIXED_PASSKEY','12345'),
                    ('BSFUZZ_STAGE339_FIXED_PASSKEY','9999999'),
                    ('BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED','0'),
                    ('BSFUZZ_TARGET_NAME','SOME_OTHER_DEVICE')]:
            bad={**good,k:v}
            with self.assertRaises(ValueError):provider_from_environment(bad)
        with self.assertRaises(ValueError):provider_from_environment({'BSFUZZ_STAGE339_FIXED_PASSKEY':'123456'})

class TestActualLoopHostOnly(unittest.TestCase):
    def test_host_only_never_requests_operator_event_and_keeps_unknown(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);(root/'bsfuzzer_verification').mkdir()
            plan=root/'plan';plan.mkdir();(plan/'summary.json').write_text('{}')
            run=root/'bsfuzzer_verification'/'child';run.mkdir()
            probe=run/'probe_result.json';probe.write_text('{}')
            manifest={'schema_version':2,'cases':[{'kind':'original_state_early','state_seed_index_1_based':91}]}
            path=root/'manifest.json';path.write_text(json.dumps(manifest))
            context={'manifest':manifest,'manifest_path':path,
                     'manifest_sha':hashlib.sha256(path.read_bytes()).hexdigest(),
                     'plan_dir':plan,'checked':[{'status':'READY_OFFLINE_ONLY'}],
                     'stage_timeout':8.0,'observe_seconds':2.0,
                     'evidence_mode':'host_only',
                     'response_input':lambda _:self.fail('Manual event prompt in unattended host-only mode'),
                     'child_runner':lambda *_:(0,probe)}
            obj=class_from_real_source()(sul=None,config_file=None,pairing_type='sc_passkey',
                                         passkey_campaign=context)
            env={'HOME':str(root),'BSFUZZ_PAIRING_TYPE':'sc_passkey',
                 'BSFUZZ_PACKET_LAYER':'6','BSFUZZ_AUTO_DISCOVER':'1',
                 'BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
            with patch.dict(os.environ,env),\
                 patch.object(api,'preflight_manifest',return_value=[{'status':'READY_OFFLINE_ONLY'}]),\
                 patch.object(api,'command_for',return_value=['python','synthetic_probe']),\
                 patch.object(api,'review_state_run',return_value={'host_mechanism':'PASS'}):
                self.assertEqual(obj.fuzz(),0)
            folders=list((root/'bsfuzzer_verification').glob('stage338b_fuzz_loop_*'))
            self.assertEqual(len(folders),1)
            summary=json.loads((folders[0]/'summary.json').read_text())
            self.assertEqual(summary['cases_host_pass'],1)
            self.assertEqual(summary['cases_host_pass_identity_unverified'],1)
            self.assertEqual(summary['cases_device_identity_correlated'],0)
            self.assertEqual(summary['stage339_evidence_mode'],'host_only')

if __name__=='__main__':unittest.main()


class TestActualLoopSerialFile(unittest.TestCase):
    def test_external_serial_file_correlates_only_same_case_app_event(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);(root/'bsfuzzer_verification').mkdir()
            plan=root/'plan';plan.mkdir();(plan/'summary.json').write_text('{}')
            probe_dir=root/'bsfuzzer_verification'/'child';probe_dir.mkdir()
            central='aa:bb:cc:dd:ee:ff'
            probe=probe_dir/'probe_result.json'
            probe.write_text(json.dumps({'central_address_for_esp32_correlation':central}))
            device=root/'monitor.log'
            device.write_text('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote 11:22:33:44:55:66\n')
            manifest={'schema_version':2,'cases':[{'kind':'original_state_early','state_seed_index_1_based':91}]}
            path=root/'manifest.json';path.write_text(json.dumps(manifest))
            def child(*args):
                with device.open('a') as f:
                    f.write('I (2) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+central+'\n')
                return 0, probe
            context={'manifest':manifest,'manifest_path':path,
                     'manifest_sha':hashlib.sha256(path.read_bytes()).hexdigest(),
                     'plan_dir':plan,'checked':[{'status':'READY_OFFLINE_ONLY'}],
                     'stage_timeout':8.0,'observe_seconds':2.0,
                     'evidence_mode':'serial_file','device_events_file':device,
                     'response_input':lambda _:self.fail('Must never request a pasted ESP event'),
                     'child_runner':child}
            obj=class_from_real_source()(sul=None,config_file=None,pairing_type='sc_passkey',
                                         passkey_campaign=context)
            env={'HOME':str(root),'BSFUZZ_PAIRING_TYPE':'sc_passkey',
                 'BSFUZZ_PACKET_LAYER':'6','BSFUZZ_AUTO_DISCOVER':'1',
                 'BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
            with patch.dict(os.environ,env),\
                 patch.object(api,'preflight_manifest',return_value=[{'status':'READY_OFFLINE_ONLY'}]),\
                 patch.object(api,'command_for',return_value=['python','synthetic_probe']),\
                 patch.object(api,'review_state_run',return_value={'host_mechanism':'PASS'}),\
                 patch.object(api,'review_one',return_value={'host_mechanism':'PASS',
                                                         'device_address_correlation':'MATCH'}):
                self.assertEqual(obj.fuzz(),0)
            out=list((root/'bsfuzzer_verification').glob('stage338b_fuzz_loop_*'))[0]
            summary=json.loads((out/'summary.json').read_text())
            self.assertEqual(summary['cases_device_identity_correlated'],1)
            self.assertEqual(summary['cases_host_pass_identity_unverified'],0)
            final=json.loads((out/'events.jsonl').read_text().splitlines()[-1])
            self.assertEqual(final['device_identity_evidence']['device_observed_central_address'],central)
            self.assertEqual(final['device_identity_evidence']['device_log_verified_by'],
                             'append_only_external_serial_file_operator_configured')
