"""Stage 3.2 offline contract tests; no radio, LLM, or real key material."""
import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PKG = 'BSFuzz.srcs.Send_Packet.passkey_prefix'
spec = importlib.util.spec_from_file_location(
    'stage32_prefix_direct', ROOT / 'srcs/Send_Packet/passkey_prefix.py'
)
prefix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prefix)
with patch.dict(sys.modules, {PKG: prefix}):
    spec = importlib.util.spec_from_file_location(
        'stage32_completion_direct', ROOT / 'srcs/Send_Packet/passkey_complete.py'
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

PREQ = bytes.fromhex('0102002d100f0f')
PRSP = bytes.fromhex('0200000d100707')

class TestPhase3Contract(unittest.TestCase):
    def test_canonical_prefix_has_twenty_full_rounds_and_one_dhkey(self):
        self.assertEqual(len(module.STAGE31_PREFIX), 46)
        self.assertEqual(module.STAGE31_PREFIX.count('smp_pairing_confirm_pkt'), 20)
        self.assertEqual(module.STAGE31_PREFIX.count('smp_pairing_random_pkt'), 20)
        self.assertEqual(module.STAGE31_PREFIX.count('smp_pairing_dhkey_check_pkt'), 1)
        self.assertEqual(module.STAGE31_PREFIX[-1], 'smp_pairing_dhkey_check_pkt')

    def test_response_must_not_add_key_distribution_flags(self):
        req = PREQ[:5] + bytes((0x03, 0x03))
        with self.assertRaisesRegex(module.FullPairingError, 'unrequested'):
            module.plan_phase3(req, PRSP)

    def test_only_negotiated_responder_keys_are_expected(self):
        result = module.plan_phase3(PREQ, PRSP)
        names = ('SM_Identity_Information',
                 'SM_Identity_Address_Information',
                 'SM_Signing_Information')
        self.assertEqual(result.responder_messages, names)
        self.assertEqual(result.initiator_messages, names)
        self.assertEqual(result.responder_mask, 7)
        self.assertEqual(result.initiator_mask, 7)

    def test_zero_optional_masks_is_legal(self):
        prsp = PRSP[:5] + b'\0\0'
        result = module.plan_phase3(PREQ, prsp)
        self.assertEqual(result.responder_messages, ())
        self.assertEqual(result.initiator_messages, ())

    def test_enc_key_bit_ignored_not_legacy_ltk_distribution(self):
        prsp = PRSP[:5] + b'\x01\x01'
        result = module.plan_phase3(PREQ, prsp)
        self.assertEqual(result.responder_messages, ())
        self.assertEqual(result.initiator_messages, ())

    def test_independent_responder_only_mask(self):
        prsp = PRSP[:5] + b'\x00\x02'
        result = module.plan_phase3(PREQ, prsp)
        self.assertEqual(result.initiator_messages, ())
        self.assertEqual(result.responder_messages,
                         ('SM_Identity_Information', 'SM_Identity_Address_Information'))

    def test_dont_silently_ignore_ctkd_linkkey_bit(self):
        with self.assertRaisesRegex(module.FullPairingError, 'cross_transport'):
            module.plan_phase3(PREQ, PRSP[:5] + b'\x0f\x07')

    def test_reserved_bits_refused(self):
        with self.assertRaises(module.FullPairingError):
            module.plan_phase3(PREQ, PRSP[:5] + b'\x87\x07')

    def test_invalid_phase1_and_insecure_pairing_refused(self):
        for bad_req, bad_rsp in (
            (PREQ[:-1], PRSP),
            (b'\xff' + PREQ[1:], PRSP),
            (PREQ, PRSP[:3] + b'\x09' + PRSP[4:]),
            (PREQ, PRSP[:4] + b'\x05' + PRSP[5:]),
        ):
            with self.subTest(bad_req=bad_req, bad_rsp=bad_rsp):
                with self.assertRaises(module.FullPairingError):
                    module.plan_phase3(bad_req, bad_rsp)

    def test_static_random_48bit_identity_compliant(self):
        for _ in range(20):
            address = module.generate_static_random_identity()
            octets = bytes.fromhex(address.replace(':', ''))
            self.assertEqual(len(octets), 6)
            self.assertEqual(octets[0] >> 6, 3)
            lower = int(address.replace(':', ''), 16) & ((1 << 46) - 1)
            self.assertNotIn(lower, (0, (1 << 46) - 1))

    def test_completion_status_never_auto_claims_esp32_bonding(self):
        record = module.CompletionRecord()
        self.assertFalse(record.device_authentication_verified)
        self.assertFalse(record.encryption_verified)
        self.assertEqual(record.status, 'not_started')
        self.assertNotIn('private_key', json.dumps(record.to_dict()))

class FakeLayer:
    def __init__(self, check):
        self.check = check
    def getfieldval(self, field):
        return self.check

class FakePacket:
    def __init__(self, name, data=b'\x33'*16):
        self.name, self.data = name, data
    def haslayer(self, name):
        return name == self.name
    def getlayer(self, name):
        return FakeLayer(self.data) if self.haslayer(name) else None

class FakePC:
    def __init__(self):
        sm = SimpleNamespace(
            preq=PREQ, prsp=PRSP, ltk=b'\x42'*16,
            peer_confirm_ok=[True]*20,
        )
        self.sm = sm
        self.ll_enc = SimpleNamespace(get_ltk=lambda: b'\x42'*16)
        self.encrypted = True
        self.receive_packet_handler = lambda packet: packet

class FakeSUL:
    def __init__(self):
        self.passkey_entry = True
        self.iat = 1
        self.return_handle_layer = ['ll_pkts', 'smp_pkts']
        self.packet_construction = FakePC()
        self.packet_send_received = lambda *args, **kwargs: []
        self.passkey_progress = {'verified_rounds': 20}

class TestHostStateMachine(unittest.TestCase):
    def setUp(self):
        self.sul = FakeSUL()
        self.session = module.FullPasskeySession(
            self.sul, stage_timeout=.01, responder_timeout=.01,
            settle_seconds=0,
        )
        self.orig_method = self.sul.packet_send_received

    def drive(self, *, rounds=20, wire=b'\x33'*16, negotiated=PRSP):
        def replay(sul, sequence, canonical):
            self.assertEqual(sequence, module.STAGE31_PREFIX)
            self.assertEqual(canonical, module.STAGE31_PREFIX)
            sul.packet_construction.sm.prsp = negotiated
            sul.packet_construction.sm.peer_confirm_ok = [True] * rounds
            sul.passkey_progress = {'verified_rounds': rounds}
        with (patch.object(module, 'replay_passkey_prefix', replay),
              patch.object(module, 'expected_responder_dhkey', return_value=b'\x33'*16),
              patch.object(self.session, '_complete_encryption') as encryption,
              patch.object(self.session, '_observe_responder_distribution') as responder,
              patch.object(self.session, '_send_initiator_distribution') as sender,
              patch.object(self.session, '_pump')):
            encryption.side_effect = lambda: setattr(self.session.record, 'encryption_verified', True)
            responder.side_effect = lambda names: self.session.record.received_key_messages.extend(names)
            sender.side_effect = lambda names: self.session.record.sent_key_messages.extend(names)
            if wire is not None:
                self.session.raw_rx.append(FakePacket('SM_DHKey_Check', wire))
            report = self.session.run()
            self.assertIs(self.sul.packet_send_received, self.orig_method)
            self.assertEqual(self.sul.packet_construction.receive_packet_handler.__name__, '<lambda>')
            return report, encryption, responder, sender

    def test_good_host_sequence_requires_external_esp32_authentication(self):
        report, encryption, responder, sender = self.drive()
        self.assertEqual(report.status, 'host_complete_device_unverified')
        self.assertEqual(report.rounds_verified, 20)
        self.assertTrue(report.responder_dhkey_verified)
        self.assertTrue(report.encryption_verified)
        self.assertTrue(report.phase3_host_observed)
        self.assertFalse(report.device_authentication_verified)
        self.assertEqual(report.error_reason, None)
        self.assertEqual(len(report.received_key_messages), 3)
        self.assertEqual(len(report.sent_key_messages), 3)
        encryption.assert_called_once()
        responder.assert_called_once()
        sender.assert_called_once()

    def test_missing_round_aborts_before_encryption(self):
        report, encryption, responder, sender = self.drive(rounds=19)
        self.assertEqual(report.status, 'failed')
        self.assertEqual(report.error_reason, 'twenty_rounds_not_verified')
        encryption.assert_not_called()
        sender.assert_not_called()

    def test_bad_peer_f6_aborts_before_encryption(self):
        report, encryption, responder, sender = self.drive(wire=b'\xff'*16)
        self.assertEqual(report.status, 'failed')
        self.assertEqual(report.error_reason, 'responder_dhkey_check_mismatch')
        encryption.assert_not_called()
        sender.assert_not_called()

    def test_missing_peer_f6_aborts_before_encryption(self):
        report, encryption, responder, sender = self.drive(wire=None)
        self.assertEqual(report.status, 'failed')
        self.assertEqual(report.error_reason, 'missing_sm_dhkey_check')
        encryption.assert_not_called()
        sender.assert_not_called()

    def test_ctkd_negotiation_aborts_before_encryption(self):
        report, encryption, responder, sender = self.drive(negotiated=PRSP[:5]+b'\x0f\x07')
        self.assertEqual(report.status, 'failed')
        self.assertEqual(report.error_reason, 'unsupported_cross_transport_linkkey')
        encryption.assert_not_called()
        sender.assert_not_called()

    def test_reject_unnegotiated_encrypted_peer_keys(self):
        self.session.decoded_rx = [FakePacket('SM_Encryption_Information')]
        with self.assertRaisesRegex(module.FullPairingError, 'unnegotiated_or_legacy'):
            self.session._reject_unexpected_distribution(
                ('SM_Identity_Information', 'SM_Identity_Address_Information'))

    def test_inherited_link_key_not_mistaken_for_legitimate_phase3(self):
        self.session.decoded_rx = [FakePacket('SM_Signing_Information')]
        with self.assertRaisesRegex(module.FullPairingError, 'unnegotiated_or_legacy'):
            self.session._reject_unexpected_distribution(())

    def test_unexpected_error_is_recorded_without_bonding_claim(self):
        with patch.object(module, 'replay_passkey_prefix', side_effect=RuntimeError('transport internal')):
            result = self.session.run()
        self.assertEqual(result.status, 'error')
        self.assertEqual(result.error_reason, 'RuntimeError')
        self.assertFalse(result.device_authentication_verified)
        self.assertIs(self.sul.packet_send_received, self.orig_method)

    def test_jw_path_not_allowed_in_reference_runner(self):
        self.sul.passkey_entry = False
        with self.assertRaisesRegex(module.FullPairingError, 'passkey_entry_not_enabled'):
            self.session.run()

    def test_reference_record_does_not_store_test_passkey_or_keys(self):
        report, *_ = self.drive()
        serialized = json.dumps(report.to_dict())
        self.assertNotIn('123456', serialized)
        self.assertNotIn((b'\x42'*16).hex(), serialized)

class TestBluetoothSpecCryptoVectors(unittest.TestCase):
    """Official Bluetooth Core sample-data vector (independent crypto library)."""
    def test_session_key_and_first_encrypted_start_response(self):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        except ImportError as error:
            self.skipTest(f'cryptography package required: {error}')
        # Bluetooth Core Vol 6, Part C, sample encryption data, explicitly
        # store MSO/LSO according to the specification's byte conventions.
        ltk = bytes.fromhex('4c68384139f574d836bcf34e9dfb01bf')
        skd_wire = bytes.fromhex('1302f1e0dfcebdac7968574635241302')
        session_key = Cipher(algorithms.AES(ltk), modes.ECB()).encryptor().update(skd_wire[::-1])
        self.assertEqual(session_key.hex(), '99ad1b5226a37e3e058e3b8e27c2c666')
        nonce = bytes.fromhex('000000008024abdcbabebaafde')
        payload = AESCCM(session_key, tag_length=4).encrypt(nonce, b'\x06', b'\x03')
        self.assertEqual(payload.hex(), '9fcda7f448')

if __name__ == '__main__':
    unittest.main()
