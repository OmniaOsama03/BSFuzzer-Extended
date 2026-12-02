"""Offline synthetic tests for Stage 3.1; no dongle, API, or ESP32 needed."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
module_spec = importlib.util.spec_from_file_location(
    'passkey_prefix_stage31', ROOT / 'srcs/Send_Packet/passkey_prefix.py')
seq = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(seq)

CANONICAL = (["ll_version_ind_pkt", "ll_feature_req_pkt", "ll_length_req_pkt",
              "smp_pairing_request_pkt", "smp_pairing_public_key_pkt"]
             + ["smp_pairing_confirm_pkt", "smp_pairing_random_pkt"] * 20
             + ["smp_pairing_dhkey_check_pkt", "ll_enc_req_pkt", "ll_start_enc_rsp_pkt"])

class FakeSUL:
    def __init__(self, missing=None, bad_round=None):
        self.missing = missing
        self.bad_round = bad_round
        self.sent = []
        self.connections = 0
        self.sm = None

    @property
    def packet_construction(self):
        return SimpleNamespace(sm=self.sm)

    def pre(self):
        self.connections += 1
        # New manager each test (matches actual data_prepare).
        self.sm = SimpleNamespace(
            prsp=None, device_public_key_x=None, device_public_key_y=None,
            ecckey_dict={}, peer_confirm=None, peer_confirm_ok=[],
            passkey_round=0, dhkey_check=None)

    def step(self, token):
        self.sent.append(token)
        sm = self.sm
        if token == 'pairing_request_pkt' and self.missing != 'pairing_response':
            sm.prsp = b'\x02' * 7
        elif token == 'pairing_public_key_pkt' and self.missing != 'public_key':
            sm.ecckey_dict = {'private_key': b'\x01' * 32, 'public_key_x': b'\x02' * 32}
            sm.device_public_key_x = b'\x03' * 32
            sm.device_public_key_y = b'\x04' * 32
        elif token == 'pairing_confirm_pkt' and self.missing != 'confirm':
            sm.peer_confirm = b'\x05' * 16
        elif token == 'pairing_random_pkt':
            round_num = sm.passkey_round + 1
            if self.missing == 'random':
                return 'empty'
            sm.peer_confirm_ok.append(round_num != self.bad_round)
            sm.passkey_round = round_num
            if sm.passkey_round == 20:
                sm.dhkey_check = b'\x06' * 16
        return 'simulated_received'

class Stage31Tests(unittest.TestCase):
    def test_prefix_before_confirm_does_not_pre_send_any_confirm(self):
        sul=FakeSUL()
        result=seq.replay_passkey_prefix(sul,CANONICAL[:5],CANONICAL)
        self.assertEqual(sul.connections,1)
        self.assertEqual(sul.sent,[s.removeprefix('smp_') for s in CANONICAL[:5]])
        self.assertEqual(sul.passkey_progress['phase'],'public_keys_exchanged')
        self.assertEqual(len(result),5)

    def test_prefix_to_round_ten_has_only_nine_verified_rounds(self):
        sul=FakeSUL()
        prefix=CANONICAL[:5+18]
        seq.replay_passkey_prefix(sul,prefix,CANONICAL)
        self.assertEqual(sul.passkey_progress['verified_rounds'],9)
        self.assertEqual(sul.connections,1)
        self.assertEqual(len(sul.sent),len(prefix))

    def test_complete_20_round_prefix_without_dhkey(self):
        sul=FakeSUL()
        seq.replay_passkey_prefix(sul,CANONICAL[:45],CANONICAL)
        self.assertEqual(sul.passkey_progress['verified_rounds'],20)
        self.assertFalse(sul.passkey_progress['bonding_verified'])
        self.assertEqual(len(sul.sent),45)

    def test_missing_pairing_response_blocks_before_public_key(self):
        sul=FakeSUL(missing='pairing_response')
        with self.assertRaisesRegex(seq.PasskeySetupError, 'missing_pairing_response'):
            seq.replay_passkey_prefix(sul,CANONICAL[:5],CANONICAL)
        self.assertNotIn('pairing_public_key_pkt',sul.sent)

    def test_missing_public_key_blocks_before_confirmation(self):
        sul=FakeSUL(missing='public_key')
        with self.assertRaisesRegex(seq.PasskeySetupError, 'missing_or_invalid_public_key'):
            seq.replay_passkey_prefix(sul,CANONICAL[:6],CANONICAL)
        self.assertNotIn('pairing_confirm_pkt',sul.sent)

    def test_missing_confirm_blocks_before_random(self):
        sul=FakeSUL(missing='confirm')
        with self.assertRaisesRegex(seq.PasskeySetupError, 'missing_peer_confirm'):
            seq.replay_passkey_prefix(sul,CANONICAL[:7],CANONICAL)
        self.assertNotIn('pairing_random_pkt',sul.sent)

    def test_missing_random_not_counted_as_verified(self):
        sul=FakeSUL(missing='random')
        with self.assertRaisesRegex(seq.PasskeySetupError, 'missing_peer_random_or_round'):
            seq.replay_passkey_prefix(sul,CANONICAL[:7],CANONICAL)
        self.assertEqual(sul.passkey_progress['verified_rounds'],0)

    def test_false_peer_confirm_aborts_before_next_round(self):
        sul=FakeSUL(bad_round=2)
        with self.assertRaisesRegex(seq.PasskeySetupError, 'peer_confirm_not_verified'):
            seq.replay_passkey_prefix(sul,CANONICAL[:11],CANONICAL)
        self.assertEqual(sul.passkey_progress['verified_rounds'],1)
        self.assertEqual(sul.sent.count('pairing_confirm_pkt'),2)

    def test_reject_noncanonical_prefix_before_radio(self):
        sul=FakeSUL()
        with self.assertRaisesRegex(seq.PasskeySetupError,'noncanonical'):
            seq.replay_passkey_prefix(sul,['smp_pairing_random_pkt'],CANONICAL)
        self.assertEqual(sul.connections,0)

    def test_reject_encrypted_phase_pending_stage32(self):
        sul=FakeSUL()
        with self.assertRaisesRegex(seq.PasskeySetupError,'encrypted_phase'):
            seq.replay_passkey_prefix(sul,CANONICAL[:47],CANONICAL)
        self.assertEqual(sul.connections,0)

    def test_stage_event_does_not_store_secrets(self):
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'progress.jsonl'
            seq.append_passkey_stage_event(
                output,candidate_index=4,prefix=CANONICAL[:5],
                progress={'phase':'public_keys_exchanged','verified_rounds':0,
                          'passkey':'123456','private_key':'sensitive'},
                status='setup_ready_for_mutation')
            raw=output.read_text()
            record=json.loads(raw)
            self.assertNotIn('123456',raw)
            self.assertNotIn('private_key',raw)
            self.assertEqual(record['progress']['phase'],'public_keys_exchanged')

if __name__ == '__main__':
    unittest.main()
