"""Frozen cross-mode state model and conservative observation mapping (offline)."""
import unittest
import hashlib,json,tempfile
from pathlib import Path
from srcs.Test_Seq_Generation.pairing_coverage_model import (
    CoverageTracker, CoverageEvidenceError, STATES, TRANSITIONS, MODEL_ID, merge_reports, MODE_STATES, MODE_EDGES, SHARED_STATES, SHARED_EDGES,
)
from scripts.review_stage339_coverage import checked_host_trace, review_campaign


class TestPairingCoverageModel(unittest.TestCase):
    def test_common_denominators_are_fixed_across_both_methods(self):
        a,b=CoverageTracker('sc').report(),CoverageTracker('sc_passkey').report()
        self.assertEqual(a['model_id'],b['model_id'])
        self.assertEqual(a['denominator_states'],len(STATES))
        self.assertEqual(a['denominator_transitions'],len(TRANSITIONS))
        self.assertEqual(a['denominator_states'],b['denominator_states'])
        self.assertEqual(a['denominator_transitions'],b['denominator_transitions'])
        self.assertEqual(len(set(STATES)),len(STATES))
        self.assertEqual(len(set(TRANSITIONS)),len(TRANSITIONS))

    def test_mode_reachable_and_common_core_denominators_expose_branch_bias(self):
        just=CoverageTracker('sc').report()
        passkey=CoverageTracker('sc_passkey').report()
        self.assertEqual(just['shared_core_denominator_states'],passkey['shared_core_denominator_states'])
        self.assertEqual(just['shared_core_denominator_transitions'],passkey['shared_core_denominator_transitions'])
        self.assertEqual(just['mode_reachable_denominator_states'],len(MODE_STATES['sc']))
        self.assertEqual(passkey['mode_reachable_denominator_states'],len(MODE_STATES['sc_passkey']))
        self.assertNotEqual(just['mode_reachable_denominator_states'],passkey['mode_reachable_denominator_states'])
        self.assertEqual(len(SHARED_STATES),10)
        self.assertTrue(len(SHARED_EDGES)>0)

    def test_reject_wrong_mode_edge_even_with_invalid_mixed_endpoints(self):
        t=CoverageTracker('sc_passkey')
        with self.assertRaises(CoverageEvidenceError):
            t.edge('peer_public_key','justworks_confirm_exchange',source='strict_host_rx',artifact='a',observed=True)

    def test_driver_send_is_not_coverage(self):
        t=CoverageTracker('sc_passkey')
        with self.assertRaises(CoverageEvidenceError):
            t.credit('connected',source='driver_send',artifact='tx.pcap',observed=True)
        with self.assertRaises(CoverageEvidenceError):
            t.credit('connected',source='strict_host_rx',artifact='log',observed=False)
        self.assertEqual(t.report()['covered_states'],0)

    def test_edges_need_both_evidenced_endpoints(self):
        t=CoverageTracker('sc_passkey')
        t.credit('connected',source='esp32_serial',artifact='monitor',observed=True)
        with self.assertRaises(CoverageEvidenceError):
            t.edge('connected','pairing_negotiated',source='strict_host_rx',artifact='probe',observed=True)
        t.credit('pairing_negotiated',source='strict_host_rx',artifact='probe',observed=True)
        t.edge('connected','pairing_negotiated',source='strict_host_rx',artifact='probe',observed=True)
        self.assertEqual(t.report()['covered_transitions'],1)

    def test_cross_mode_states_never_credited(self):
        with self.assertRaises(CoverageEvidenceError):
            CoverageTracker('sc').credit('passkey_confirm_exchange',source='strict_host_rx',artifact='x',observed=True)
        with self.assertRaises(CoverageEvidenceError):
            CoverageTracker('sc_passkey').credit('justworks_confirm_exchange',source='strict_host_rx',artifact='x',observed=True)

    def test_19_verified_rounds_are_not_20_distinct_protocol_states(self):
        t=CoverageTracker('sc_passkey')
        checked_host_trace(t,{'prefix_verified_rounds':19,'device_observation':'peer_pairing_failed_observed'},
                           evidence_path='trace#sha256=abc',host_mechanism='PASS')
        r=t.report()
        self.assertEqual(r['strict_host_verified_passkey_rounds_max'],19)
        self.assertNotIn('passkey_20_verified',r['state_ids'])
        self.assertIn('pairing_failed',r['state_ids'])
        self.assertNotIn('device_auth_success',r['state_ids'])
        self.assertLess(r['covered_states'],r['denominator_states'])

    def test_20_rounds_do_not_imply_dhkey_or_encryption(self):
        t=CoverageTracker('sc_passkey')
        checked_host_trace(t,{'prefix_verified_rounds':20,'mutation_transmission':'attempted'},
                           evidence_path='trace',host_mechanism='PASS')
        self.assertIn('passkey_20_verified',t.states)
        self.assertNotIn('responder_dhkey_verified',t.states)
        self.assertNotIn('link_encrypted',t.states)

    def test_verified_dhkey_and_encryption_require_explicit_flags(self):
        t=CoverageTracker('sc_passkey')
        checked_host_trace(t,{'rounds_verified':20,'responder_dhkey_verified':True,
                              'encryption_verified':True,'phase3_host_observed':True},
                           evidence_path='reference_host_result',host_mechanism='PASS')
        self.assertIn('host_complete',t.states)
        self.assertNotIn('device_auth_success',t.states)
        self.assertEqual(t.rounds_verified,20)

    def test_unreviewed_trace_is_zero_not_inferred(self):
        t=CoverageTracker('sc_passkey')
        checked_host_trace(t,{'prefix_verified_rounds':20},evidence_path='trace',host_mechanism='FAIL')
        self.assertEqual(t.report()['covered_states'],0)

    def test_merge_refuses_mode_or_model_mismatch(self):
        a=CoverageTracker('sc_passkey').report()
        with self.assertRaises(CoverageEvidenceError):merge_reports([a],mode='sc')
        a['model_id']='fake'
        with self.assertRaises(CoverageEvidenceError):merge_reports([a],mode='sc_passkey')


class TestStage339CoverageArtifactIntegrity(unittest.TestCase):
    def test_review_rejects_changed_probe_result_and_counts_verified_only(self):
        with tempfile.TemporaryDirectory() as d:
            campaign=Path(d)/'stage338b_fuzz_loop_test';campaign.mkdir()
            result=campaign/'child'/'probe_result.json'
            result.parent.mkdir()
            result.write_text(json.dumps({'prefix_verified_rounds':19,
                    'device_observation':'peer_pairing_failed_observed'}))
            expected=hashlib.sha256(result.read_bytes()).hexdigest()
            (campaign/'summary.json').write_text(json.dumps({
                'kind':'stage338b_original_Fuzz_Session_fuzz_passkey_campaign',
                'manifest_sha256':'abcdef','total_requested':1,
                'stage339_evidence_mode':'host_only'}))
            (campaign/'manifest_snapshot.json').write_text(json.dumps({
                'dispatcher':'Fuzz_Session.fuzz','manifest_sha256':'abcdef'}))
            (campaign/'events.jsonl').write_text(json.dumps({
                'case_number':1,'status':'host_pass_identity_unverified',
                'host_review':{'host_mechanism':'PASS'},
                'probe_result_path':str(result),
                'probe_result_sha256':expected})+'\n')
            report=review_campaign(campaign)
            self.assertEqual(report['counts']['host_reviewed_cases'],1)
            self.assertEqual(report['strict_host_verified_passkey_rounds_max'],19)
            self.assertFalse(report['final_contract_coverage_valid'])
            result.write_text(result.read_text()+' ')
            with self.assertRaisesRegex(ValueError,'changed or lacks frozen'):
                review_campaign(campaign)


if __name__=='__main__':unittest.main()
