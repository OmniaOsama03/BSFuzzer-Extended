"""Stage 5.6 supplementary state-probe policy: offline tests, no BLE.

Covers the explicit policy switch, the peer-terminated partial-path check, and
the host review gate. The frozen default (stop_on_inconclusive) must behave
exactly as before; the supplementary policy must accept ONLY an internally
consistent peer-terminated partial path, never an uncertain stop or an error.
"""
from __future__ import annotations
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'scripts')]
import run_stage337_state as launcher
import review_stage337_state as review

TOKENS = ['smp_pairing_request_pkt', 'smp_pairing_confirm_pkt', 'll_feature_req_pkt']


def step(i, outcome='matching_link_traffic_only_no_definitive_verdict'):
    return {'token_index': i, 'original_token': TOKENS[i], 'driver_send_attempted': True,
            'driver_send_returned': True, 'serialized_sha256': 'a'*64,
            'observation': {'outcome': outcome}}


def partial_trace(sent=2, outcome='peer_pairing_failed_observed'):
    return {'kind': 'original_state_seed_fresh_connection_exact_path',
            'status': launcher.PEER_TERMINATED_PARTIAL, 'stop_reason': outcome,
            'sent_step_count': sent, 'unsent_suffix': TOKENS[sent:], 'original_tokens': TOKENS,
            'steps': [step(i) for i in range(sent-1)] + [step(sent-1, outcome)],
            'stop_on_inconclusive_state': False, 'state_probe_policy': launcher.CONTINUE_RECORD_PARTIAL,
            'air_delivery': 'not_proven', 'spec_validation': 'not_evaluated',
            'no_canonical_prefix_or_suffix_inserted': True, 'no_authentication_claim': True,
            'central_address_for_esp32_correlation': 'c0:11:22:33:44:55'}


class TestPolicySwitch(unittest.TestCase):
    def test_unset_is_frozen_default(self):
        self.assertEqual(launcher.state_probe_policy({}), launcher.STOP_ON_INCONCLUSIVE)

    def test_explicit_supplementary_policy(self):
        env = {launcher.STATE_PROBE_POLICY_ENV: 'continue_record_partial'}
        self.assertEqual(launcher.state_probe_policy(env), launcher.CONTINUE_RECORD_PARTIAL)

    def test_unknown_value_refused(self):
        for value in ('', 'continue', 'CONTINUE_RECORD_PARTIAL', 'stop'):
            with self.assertRaises(ValueError):
                launcher.state_probe_policy({launcher.STATE_PROBE_POLICY_ENV: value})


class TestPartialPath(unittest.TestCase):
    def test_consistent_pairing_failed_partial_accepted(self):
        self.assertTrue(launcher.peer_terminated_partial_path(partial_trace(), TOKENS))

    def test_termination_outcomes_accepted(self):
        for outcome in ('peer_terminated_observed', 'peer_disconnected_observed'):
            self.assertTrue(launcher.peer_terminated_partial_path(partial_trace(1, outcome), TOKENS))

    def test_uncertain_stop_is_not_partial(self):
        t = partial_trace(); t['status'] = 'stopped_on_uncertain_link_state'
        self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_error_status_is_not_partial(self):
        t = partial_trace(); t['status'] = 'not_completed'
        self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_last_observation_must_be_terminal(self):
        t = partial_trace(); t['steps'][-1]['observation']['outcome'] = 'no_matching_link_response_observed'
        t['stop_reason'] = 'no_matching_link_response_observed'
        self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_stop_reason_must_match_last_observation(self):
        t = partial_trace(); t['stop_reason'] = 'peer_terminated_observed'
        self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_suffix_must_be_exact_unsent_remainder(self):
        t = partial_trace(); t['unsent_suffix'] = TOKENS[1:]
        self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_step_count_must_match_sent(self):
        t = partial_trace(); t['steps'] = t['steps'][:-1]
        self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_zero_or_full_sent_is_not_partial(self):
        for sent in (0, len(TOKENS)):
            t = partial_trace(); t['sent_step_count'] = sent
            self.assertFalse(launcher.peer_terminated_partial_path(t, TOKENS))

    def test_adapter_copy_agrees_with_launcher(self):
        sys.path.insert(0, str(ROOT/'srcs'))
        from Oracle.adapters.campaign import peer_terminated_partial_state_path, CONTINUE_RECORD_PARTIAL
        self.assertEqual(CONTINUE_RECORD_PARTIAL, launcher.CONTINUE_RECORD_PARTIAL)
        variants = [partial_trace(), partial_trace(1, 'peer_terminated_observed')]
        for mutate in (lambda t: t.update(status='stopped_on_uncertain_link_state'),
                       lambda t: t.update(unsent_suffix=[]),
                       lambda t: t.update(stop_reason='x'),
                       lambda t: t.update(sent_step_count=3),
                       lambda t: t['steps'][-1]['observation'].update(outcome='matching_link_traffic_only_no_definitive_verdict')):
            t = partial_trace(); mutate(t); variants.append(t)
        for t in variants:
            self.assertEqual(peer_terminated_partial_state_path(t, TOKENS),
                             launcher.peer_terminated_partial_path(t, TOKENS))


class TestReviewGate(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.folder = Path(self.temp.name)
        probe_code = ROOT/'srcs/Send_Packet/passkey_state_probe.py'
        self.source = {'original_seed_unmodified': {'path': ','.join(TOKENS), 'packet_name': TOKENS[0]},
                       'original_tokens': TOKENS, 'source_seed_sha256': 'h'*64,
                       'source_plan_summary_sha256': 'a'*64,
                       'source_code_sha256': {'srcs/Send_Packet/passkey_state_probe.py':
                                              hashlib.sha256(probe_code.read_bytes()).hexdigest()}}
        self.plan = {'kind': 'stage337_exact_original_early_state_development_probe', 'schema_version': 1,
                     'source_plan_dir': '/notreal', 'state_seed_index_1_based': 7, **copy.deepcopy(self.source),
                     'policy': {'state_probe_policy': launcher.CONTINUE_RECORD_PARTIAL}}
        self.trace = partial_trace()

    def tearDown(self):
        self.temp.cleanup()

    def run_review(self, address=None):
        (self.folder/'plan.json').write_text(json.dumps(self.plan))
        (self.folder/'probe_result.json').write_text(json.dumps(self.trace))
        with patch.object(review, 'select_state', return_value=self.source):
            return review.review(self.folder, esp32_address=address)

    def test_supplementary_partial_path_passes_with_disclosure(self):
        r = self.run_review('c0:11:22:33:44:55')
        self.assertEqual(r['host_mechanism'], 'PASS')
        self.assertEqual(r['state_path_completion'], 'peer_terminated_before_suffix')
        self.assertEqual((r['original_state_tokens_sent'], r['original_state_tokens_total']), (2, 3))
        self.assertEqual(r['device_spec_verdict'], 'NOT_EVALUATED')

    def test_frozen_policy_plan_still_rejects_partial(self):
        self.plan['policy'] = {}
        with self.assertRaises(review.StateReviewError):
            self.run_review()

    def test_policy_must_be_recorded_in_trace_too(self):
        self.trace['state_probe_policy'] = 'stop_on_inconclusive'
        with self.assertRaises(review.StateReviewError):
            self.run_review()

    def test_trace_must_show_inconclusive_stop_disabled(self):
        self.trace['stop_on_inconclusive_state'] = True
        with self.assertRaises(review.StateReviewError):
            self.run_review()

    def test_uncertain_stop_never_passes_even_under_supplementary(self):
        self.trace['status'] = 'stopped_on_uncertain_link_state'
        with self.assertRaises(review.StateReviewError):
            self.run_review()

    def test_full_path_under_supplementary_policy_passes(self):
        self.trace.update(status='all_original_tokens_sent_host_only', stop_reason=None, sent_step_count=3,
                          unsent_suffix=[], steps=[step(i) for i in range(3)])
        r = self.run_review()
        self.assertEqual(r['state_path_completion'], 'all_original_tokens_sent')
        self.assertEqual(r['original_state_tokens_sent'], 3)


if __name__ == '__main__':
    unittest.main()
