"""Offline Stage 3.3.6 gate tests. No BLE hardware, no mutation TX."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import review_stage336_hardware as r
from run_stage335_validation import case_by_name


class Stage336GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.xml = self.root / 'reviewed.xml'
        self.xml.write_text('<root><packet name="SM_Random"/></root>')
        self.files = {'scripts/run_stage334_probe.py': b'fixed-runner',
                      'srcs/Send_Packet/passkey_mutation_probe.py': b'fixed-probe',
                      'config/semfuzz_config.json': b'fixed-config'}
        for n in range(9):
            self.files[f'tests/pairing/fixture_{n}.py'] = f'fixed-{n}'.encode()
        for name, data in self.files.items():
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)

    def fixture(self, case_name='public_key_x'):
        case = case_by_name(case_name)
        width = 32 if case.target in ('public_key_x','public_key_y') else (1 if case.target.startswith('request_') else 16)
        seed = ['packet','SM_layer','field', ('ab'*width)]
        catalog = {case.name: {'original_seed': seed, 'round_1_based': case.round,
                               'seed_index_1_based': case.index}}
        source_hashes = {name: hashlib.sha256(data).hexdigest() for name,data in self.files.items()}
        plan = {'kind':'stage334_explicit_one_original_smp_field_development_probe',
                'schema_version': 1, 'target':case.target, 'round_1_based':case.round,
                'original_mutation':copy.deepcopy(seed), 'sources_sha256':source_hashes,
                'xml':{'path':str(self.xml),
                       'sha256':hashlib.sha256(self.xml.read_bytes()).hexdigest(),
                       'selection':'explicit_development_override'},
                'policy':{'case_count':1, 'confirm_followup_random_enabled':case.confirm_followup,
                          'state_mutation_mapping':'still_not_approved_or_enabled',
                          'final_campaign':'not_enabled',
                          'seed':'exact_original_bytes_no_padding_or_truncation'}}
        if case.target in r.STAGE333_TARGETS:
            plan['kind'] = 'stage33_3_single_original_seed_development_probe'
            plan['original_seed_index_1_based'] = case.index
            plan['unmutated_prerequisite_tokens'] = ['smp_pairing_request_pkt']
            plan['unmutated_prerequisite_count'] = 1
            plan['xml_selection'] = {'source':'explicit_development_override',
                'path':str(self.xml),
                'sha256':hashlib.sha256(self.xml.read_bytes()).hexdigest()}
            del plan['xml']
            plan['policy'] = {
                'prefix':'stage32_strict_unmutated_only',
                'mutation':'exact_original_16_octets_in_one_smp_field',
                'mutation_tx':'one_driver_send_attempt_no_application_retry',
                'after_mutation':'observe_only_no_state_machine_updates_no_suffix',
                'crypto':'no_authentication_recomputation_after_mutation',
                'air_delivery':'not_proven_by_host_send',
                'test_scope':'development_not_final_fuzzing_comparison'}
        rounds = 20 if case.target in ('dhkey_check','phase3_identity_irk') else case.round - 1 if case.round else 0
        trace = {'status':'observation_recorded','error_reason':None,
                 'mutation_transmission':'attempted','driver_send_returned':True,
                 'prefix_verified_rounds': rounds,'spec_validation':'not_evaluated',
                 'fault_classification':'not_assessed','air_delivery':'not_proven',
                 'device_observation':'peer_pairing_failed_observed',
                 'central_address_for_esp32_correlation':'aa:bb:cc:dd:ee:ff',
                 'continuation':'none_after_mutation',
                 'observation': {'outcome':'peer_pairing_failed_observed'},
                 'packet_verification': {'mutation_field_sha256':hashlib.sha256(bytes.fromhex(seed[3])).hexdigest(),
                                         'smp_payload_exact_seed_verified': True}}
        if case.confirm_followup:
            trace['continuation'] = 'one_original_random_after_mutated_confirm'
            trace['confirm_followup_evidence'] = {
                'reference_random_transmission':'attempted',
                'reference_random_driver_send_returned':True,
                'reference_random_sha256':'c'*64,
                'further_smp_suffix_sent':False}
        if case.target == 'phase3_identity_irk':
            trace.update(status='phase3_mutation_sent_host_only',
                         responder_dhkey_verified=True, encryption_verified=True,
                         reference_phase3_host_complete=False,
                         continuation='intentionally_stopped_before_remaining_initiator_keys',
                         mutation_evidence={
                             'payload_verified':True, 'encrypted_frame_constructed':True,
                             'reference_terminated_intentionally':True,
                             'mutated_irk_sha256':hashlib.sha256(bytes.fromhex(seed[3])).hexdigest(),
                             'cryptography_policy':'normal_LE_CCM_for_mutated_cleartext_payload_exactly_once'})
        run = self.root / 'stage334_one_mutation_testcase'
        run.mkdir(exist_ok=True)
        (run/'plan.json').write_text(json.dumps(plan))
        (run/'probe_result.json').write_text(json.dumps(trace))
        return case, catalog, run, plan, trace

    def review(self, case, cat, run, *, addr=None):
        return r.verify_saved_run(case, run, root=self.root, catalog=cat,
                                  esp32_address=addr)

    def test_every_reviewed_case_supported_by_host_gate(self):
        for item in r.CASES:
            with self.subTest(case=item.name):
                case,cat,run,_,_=self.fixture(item.name)
                report=self.review(case,cat,run)
                self.assertEqual(report['host_mechanism'],'PASS')

    def test_valid_public_key_host_evidence(self):
        case,catalog,run,_,_=self.fixture()
        result=self.review(case,catalog,run)
        self.assertEqual(result['host_mechanism'], 'PASS')
        self.assertEqual(result['device_address_correlation'], 'PENDING_EXTERNAL_ESP32_EVIDENCE')
        self.assertEqual(result['on_air_delivery'], 'NOT_PROVEN')

    def test_valid_confirm_round20_with_followup(self):
        case,cat,run,_,_=self.fixture('confirm_round20_with_random')
        self.assertEqual(self.review(case,cat,run,addr='AA:BB:CC:DD:EE:FF')['device_address_correlation'], 'MATCH')
        self.assertEqual(self.review(case,cat,run)['verified_prerequisite_rounds'],19)

    def test_valid_random_round20(self):
        case,cat,run,plan,_=self.fixture('random_round20')
        self.assertEqual(plan['kind'], 'stage33_3_single_original_seed_development_probe')
        self.assertEqual(self.review(case,cat,run)['verified_prerequisite_rounds'], 19)

    def test_valid_dhkey_check_round_count(self):
        case,cat,run,plan,_=self.fixture('dhkey_check')
        self.assertEqual(plan['kind'], 'stage33_3_single_original_seed_development_probe')
        self.assertEqual(self.review(case,cat,run)['verified_prerequisite_rounds'], 20)

    def test_stage333_refuses_stage334_plan_schema(self):
        self.check_failure('random_round20',
             lambda p,t:p.__setitem__('kind','stage334_explicit_one_original_smp_field_development_probe'),
             'kind')

    def test_stage333_refuses_wrong_seed_index(self):
        self.check_failure('dhkey_check',
             lambda p,t:p.__setitem__('original_seed_index_1_based',84),
             'seed index')

    def test_stage333_refuses_continuation(self):
        self.check_failure('random_round20',
             lambda p,t:p['policy'].__setitem__('after_mutation','auto_continue'),
             'continuation')

    def test_stage333_refuses_unreviewed_xml(self):
        self.check_failure('random_round20',
             lambda p,t:p['xml_selection'].__setitem__('source','fuzzer_config_default'),
             'XML')

    def test_valid_phase3_is_host_only_not_device_verdict(self):
        case,cat,run,_,_=self.fixture('phase3_irk')
        report=self.review(case,cat,run)
        self.assertIn('Identity Address',report['note'])
        self.assertEqual(report['device_spec_verdict'],'NOT_EVALUATED')

    def check_failure(self, case_name, alter, match=''):
        case,cat,run,plan,trace=self.fixture(case_name)
        alter(plan,trace)
        (run/'plan.json').write_text(json.dumps(plan))
        (run/'probe_result.json').write_text(json.dumps(trace))
        with self.assertRaises(r.VerificationError) as cx:
            self.review(case,cat,run)
        if match:
            self.assertIn(match,str(cx.exception))

    def test_reject_mutated_original_seed(self):
        self.check_failure('public_key_x', lambda p,t:p['original_mutation'].__setitem__(3,'00'*32),'original')

    def test_reject_unexpected_target(self):
        self.check_failure('public_key_x',lambda p,t:p.__setitem__('target','random'),'target')

    def test_reject_unexpected_round(self):
        self.check_failure('confirm_round20_with_random',lambda p,t:p.__setitem__('round_1_based',1),'round')

    def test_reject_wrong_prefix_round_count(self):
        self.check_failure('random_round20', lambda p,t:t.__setitem__('prefix_verified_rounds',20),'rounds')

    def test_reject_mutation_not_sent(self):
        self.check_failure('random_round20',lambda p,t:t.__setitem__('mutation_transmission','not_attempted'),'attempted')

    def test_reject_driver_send_not_returned(self):
        self.check_failure('public_key_x',lambda p,t:t.__setitem__('driver_send_returned',False),'driver send')

    def test_reject_internal_error_even_when_status_pass(self):
        self.check_failure('public_key_x',lambda p,t:t.__setitem__('error_reason','bad_rx'),'error')

    def test_reject_unsafe_continuation_policy(self):
        self.check_failure('confirm_round20_with_random',lambda p,t:p['policy'].__setitem__('confirm_followup_random_enabled',False),'continuation')

    def test_reject_state_mutations_implicitly_authorized(self):
        self.check_failure('public_key_x',lambda p,t:p['policy'].__setitem__('state_mutation_mapping','auto'),'State')

    def test_reject_wrong_mutation_sha(self):
        self.check_failure('public_key_x',lambda p,t:t['packet_verification'].__setitem__('mutation_field_sha256','0'*64),'hash')

    def test_reject_unchecked_smp_bytes(self):
        self.check_failure('public_key_x',lambda p,t:t['packet_verification'].__setitem__('smp_payload_exact_seed_verified',False),'mutation verification')

    def test_reject_confirm_original_random_not_sent(self):
        self.check_failure('confirm_round20_with_random',lambda p,t:t['confirm_followup_evidence'].__setitem__('reference_random_driver_send_returned',False),'Random')

    def test_reject_phase3_without_encryption(self):
        self.check_failure('phase3_irk',lambda p,t:t.__setitem__('encryption_verified',False),'encryption')

    def test_reject_phase3_fabricated_completion(self):
        self.check_failure('phase3_irk',lambda p,t:t.__setitem__('reference_phase3_host_complete',True),'reference completion')

    def test_reject_phase3_modified_irk_hash(self):
        self.check_failure('phase3_irk',lambda p,t:t['mutation_evidence'].__setitem__('mutated_irk_sha256','f'*64),'original mutation')

    def test_reject_mismatched_device_address(self):
        case,cat,run,_,_=self.fixture('request_iocap')
        with self.assertRaisesRegex(r.VerificationError,'DO NOT MATCH'):
            self.review(case,cat,run,addr='11:22:33:44:55:66')

    def test_reject_bad_device_address_format(self):
        case,cat,run,_,_=self.fixture('request_iocap')
        with self.assertRaisesRegex(r.VerificationError,'colon-delimited'):
            self.review(case,cat,run,addr='missing')

    def test_reject_mismatched_xml(self):
        case,cat,run,_,_=self.fixture('public_key_x')
        self.xml.write_text('<changed/>')
        with self.assertRaisesRegex(r.VerificationError,'XML'):
            self.review(case,cat,run)

    def test_reject_mismatched_source_hash(self):
        case,cat,run,_,_=self.fixture('public_key_x')
        (self.root/'scripts/run_stage334_probe.py').write_text('tampered')
        with self.assertRaisesRegex(r.VerificationError,'sources changed'):
            self.review(case,cat,run)

    def test_reject_incomplete_host_result(self):
        case,cat,run,_,_=self.fixture('public_key_x')
        (run/'probe_result.json').unlink()
        with self.assertRaises(FileNotFoundError):
            self.review(case,cat,run)

    def test_stage333_preflight_ready(self):
        case,cat,run,plan,trace=self.fixture('random_round20')
        payload = {'target':case.target, 'round_1_based':case.round,
                   'original_mutation':cat[case.name]['original_seed'],
                   'active_xml_precheck':'ready',
                   'xml_selection':plan['xml_selection'], 'policy':plan['policy']}
        fake=Mock(return_value=Mock(returncode=0,
            stdout='STAGE 3.3.3 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload)+'\nPLAN ONLY',
            stderr=''))
        report=r.preflight_one(case,run,run=fake,catalog=cat)
        self.assertEqual(report['status'],'READY_OFFLINE_ONLY')
        cmd=fake.call_args.args[0]
        self.assertTrue(cmd[1].endswith('run_stage333_one_mutation.py'))
        self.assertIn('--plan',cmd)
        self.assertNotIn('--live',cmd)

    def test_stage333_preflight_rejects_wrong_schema(self):
        case,cat,run,plan,trace=self.fixture('random_round20')
        payload = {'target':case.target, 'round_1_based':case.round,
                   'original_mutation':cat[case.name]['original_seed'],
                   'active_xml_precheck':'ready',
                   'xml_selection':plan['xml_selection'],
                   'policy':{'mutation':'unapproved'}}
        fake=Mock(return_value=Mock(returncode=0,
            stdout='STAGE 3.3.3 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload),stderr=''))
        with self.assertRaises(r.VerificationError):
            r.preflight_one(case,run,run=fake,catalog=cat)

    def test_preflight_ready_uses_only_plan(self):
        case,cat,run,plan,trace=self.fixture('public_key_x')
        payload = {'target':case.target, 'round_1_based':case.round,
                   'original_mutation':cat[case.name]['original_seed'],
                   'active_xml_precheck':'ready',
                   'xml':plan['xml'],
                   'policy':plan['policy']}
        fake=Mock(return_value=Mock(returncode=0,stdout='prefix\nSTAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload)+'\nPLAN ONLY',stderr=''))
        report=r.preflight_one(case,run,run=fake,catalog=cat)
        self.assertEqual(report['status'],'READY_OFFLINE_ONLY')
        cmd=fake.call_args.args[0]
        self.assertIn('--plan',cmd)
        self.assertNotIn('--live',cmd)

    def test_preflight_rejects_default_xml_selection(self):
        case,cat,run,plan,trace=self.fixture('public_key_x')
        payload = {'target':case.target,'round_1_based':case.round,
                   'original_mutation':cat[case.name]['original_seed'],
                   'active_xml_precheck':'ready',
                   'xml':{**plan['xml'],'selection':'fuzzer_config_default'},
                   'policy':plan['policy']}
        fake=Mock(return_value=Mock(returncode=0,stdout='STAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload),stderr=''))
        with self.assertRaisesRegex(r.VerificationError,'explicit reviewed override'):
            r.preflight_one(case,run,run=fake,catalog=cat)

    def test_preflight_fails_if_xml_not_ready(self):
        case,cat,run,plan,trace=self.fixture('public_key_x')
        payload = {'target':case.target, 'round_1_based':case.round,
                   'original_mutation':cat[case.name]['original_seed'],
                   'active_xml_precheck':'blocked:missing_xml',
                   'xml':plan['xml'], 'policy':plan['policy']}
        fake=Mock(return_value=Mock(returncode=0,stdout='STAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload),stderr=''))
        with self.assertRaisesRegex(r.VerificationError,'precheck'):
            r.preflight_one(case,run,run=fake,catalog=cat)

    def test_preflight_fails_if_script_returns_nonzero(self):
        case,cat,run,plan,trace=self.fixture('public_key_x')
        fake=Mock(return_value=Mock(returncode=2,stdout='',stderr='error: expected'))
        with self.assertRaisesRegex(r.VerificationError,'expected'):
            r.preflight_one(case,run,run=fake,catalog=cat)

    def test_preflight_rejects_unapproved_followup(self):
        case,cat,run,plan,trace=self.fixture('confirm_round1_with_random')
        payload = {'target':case.target, 'round_1_based':case.round,
                   'original_mutation':cat[case.name]['original_seed'],
                   'active_xml_precheck':'ready',
                   'xml':plan['xml'],
                   'policy':{**plan['policy'],'confirm_followup_random_enabled':False}}
        fake=Mock(return_value=Mock(returncode=0,stdout='STAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload),stderr=''))
        with self.assertRaisesRegex(r.VerificationError,'continuation'):
            r.preflight_one(case,run,run=fake,catalog=cat)

    def test_preflight_fails_if_plan_changes_original_seed(self):
        case,cat,run,plan,trace=self.fixture('public_key_x')
        payload = {'target':case.target, 'round_1_based':case.round,
                   'original_mutation':['substituted'], 'active_xml_precheck':'ready',
                   'xml':plan['xml'],'policy':plan['policy']}
        fake=Mock(return_value=Mock(returncode=0,stdout='STAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN\n'+json.dumps(payload),stderr=''))
        with self.assertRaisesRegex(r.VerificationError,'original seed'):
            r.preflight_one(case,run,run=fake,catalog=cat)


if __name__ == '__main__':
    unittest.main()
