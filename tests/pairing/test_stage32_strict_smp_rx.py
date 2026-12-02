"""Offline transport regression: one TX, wait for *specific* SMP reply.

No radio, API calls, encryption keys, pairing credentials, or source changes.
"""
import importlib.util
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    'stage32_rx_target', ROOT / 'srcs/Send_Packet/passkey_prefix.py')
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class Frame:
    def __init__(self, *layers, address=123):
        self.layers = set(layers)
        self.access_addr = address

    def haslayer(self, layer):
        return layer in self.layers


class Driver:
    def __init__(self, frames):
        self.frames = list(frames)
        self.sent = []

    def send(self, packet):
        self.sent.append(packet)

    def raw_receive(self):
        if self.frames:
            return self.frames.pop(0)
        time.sleep(0.002)
        return None


class PacketConstructor:
    def __init__(self):
        self.access_address = 123
        self.encrypted = False
        self.ll_enc = types.SimpleNamespace(ll_encryption=False)
        self.sm = types.SimpleNamespace(peer_confirm=None, prsp=None, peer_random=None)
        self.processed = []

    def receive_packet_handler(self, frame):
        self.processed.append(frame)
        if frame.haslayer('SM_Confirm'):
            self.sm.peer_confirm = bytes(16)
        if frame.haslayer('SM_Pairing_Response'):
            self.sm.prsp = b'\x02' * 7
        return frame


class SUL:
    def __init__(self, frames, request_layer='SM_Confirm'):
        self.driver = Driver(frames)
        self.packet_construction = PacketConstructor()
        self.request_layer = request_layer
        self.passkey_progress = {'verified_rounds': 0}
        self.passkey_reference_rx_packets = []
        self.passkey_reference_rx_stats = []
        self.get_packets = []

    def get_packet(self, name):
        self.get_packets.append(name)
        return Frame(self.request_layer)


class TransportTests(unittest.TestCase):
    def _fake_scapy(self):
        # The real module imports Scapy only within this helper; use a decoder
        # that returns already-built Frames. Nothing accesses real BLE hardware.
        scapy = types.ModuleType('scapy')
        layers = types.ModuleType('scapy.layers')
        ble = types.ModuleType('scapy.layers.bluetooth4LE')
        ble.BTLE = lambda raw: raw
        return patch.dict(sys.modules, {
            'scapy': scapy, 'scapy.layers': layers,
            'scapy.layers.bluetooth4LE': ble,
        })

    def test_unrelated_ll_packet_does_not_satisfy_peer_confirm(self):
        sul = SUL([Frame('LL_LENGTH_RSP'), Frame('SM_Confirm')])
        with self._fake_scapy():
            result = mod.send_and_wait_for_passkey_response(
                sul, 'pairing_confirm_pkt', timeout_seconds=.15)
        self.assertEqual(result, 'SM_Confirm')
        self.assertEqual(len(sul.driver.sent), 1)
        self.assertEqual(len(sul.packet_construction.processed), 2)
        self.assertEqual(sul.passkey_reference_rx_stats[0]['received_frames'], 2)
        self.assertEqual(sul.passkey_reference_rx_stats[0]['outcome'], 'expected_received')
        self.assertEqual(sul.packet_construction.sm.peer_confirm, bytes(16))

    def test_other_connection_cannot_satisfy_expected_reply(self):
        sul = SUL([Frame('SM_Confirm', address=999), Frame('SM_Confirm')])
        with self._fake_scapy():
            mod.send_and_wait_for_passkey_response(sul, 'pairing_confirm_pkt', timeout_seconds=.1)
        self.assertEqual(len(sul.packet_construction.processed), 1)
        self.assertEqual(sul.passkey_reference_rx_stats[0]['observed_layers']['other_access_address'], 1)

    def test_timeout_keeps_distinction_between_empty_and_other_rx(self):
        sul = SUL([Frame('LL_LENGTH_RSP')])
        with self._fake_scapy():
            with self.assertRaisesRegex(mod.PasskeySetupError, 'timeout_waiting_sm_confirm'):
                mod.send_and_wait_for_passkey_response(sul, 'pairing_confirm_pkt', timeout_seconds=.025)
        self.assertEqual(len(sul.driver.sent), 1)
        self.assertEqual(sul.passkey_reference_rx_stats[0]['outcome'], 'timed_out')
        self.assertEqual(sul.passkey_reference_rx_stats[0]['received_frames'], 1)

    def test_missing_radio_response_never_resends(self):
        sul = SUL([])
        with self._fake_scapy():
            with self.assertRaises(mod.PasskeySetupError):
                mod.send_and_wait_for_passkey_response(sul, 'pairing_confirm_pkt', timeout_seconds=.02)
        self.assertEqual(len(sul.driver.sent), 1)
        self.assertEqual(sul.passkey_reference_rx_stats[0]['received_frames'], 0)

    def test_peer_failure_aborts_without_advancing(self):
        sul = SUL([Frame('SM_Failed')])
        with self._fake_scapy():
            with self.assertRaisesRegex(mod.PasskeySetupError, 'peer_pairing_failed'):
                mod.send_and_wait_for_passkey_response(sul, 'pairing_confirm_pkt', timeout_seconds=.10)
        self.assertEqual(len(sul.driver.sent), 1)
        self.assertEqual(sul.passkey_reference_rx_stats[0]['outcome'], 'peer_pairing_failed')

    def test_peer_disconnect_aborts_without_advancing(self):
        sul = SUL([Frame('LL_TERMINATE_IND')])
        with self._fake_scapy():
            with self.assertRaisesRegex(mod.PasskeySetupError, 'peer_disconnected'):
                mod.send_and_wait_for_passkey_response(sul, 'pairing_confirm_pkt', timeout_seconds=.10)
        self.assertEqual(len(sul.driver.sent), 1)

    def test_request_response_is_processed_with_real_handler(self):
        sul = SUL([Frame('LL_FEATURE_RSP'), Frame('SM_Pairing_Response')],
                  request_layer='SM_Pairing_Request')
        with self._fake_scapy():
            result = mod.send_and_wait_for_passkey_response(
                sul, 'pairing_request_pkt', timeout_seconds=.15)
        self.assertEqual(result, 'SM_Pairing_Response')
        self.assertEqual(sul.packet_construction.sm.prsp, b'\x02' * 7)

    def test_plaintext_precondition_fail_closed_before_tx(self):
        sul = SUL([])
        sul.packet_construction.encrypted = True
        with self._fake_scapy():
            with self.assertRaisesRegex(mod.PasskeySetupError, 'must_be_unencrypted'):
                mod.send_and_wait_for_passkey_response(sul, 'pairing_confirm_pkt', timeout_seconds=.05)
        self.assertEqual(sul.driver.sent, [])

    def test_bad_constructed_request_does_not_send(self):
        sul = SUL([], request_layer='SM_Pairing_Response')
        with self._fake_scapy():
            with self.assertRaisesRegex(mod.PasskeySetupError, 'invalid_pairing_request_packet'):
                mod.send_and_wait_for_passkey_response(sul, 'pairing_request_pkt', timeout_seconds=.05)
        self.assertEqual(sul.driver.sent, [])

    def test_unknown_packet_rejected(self):
        sul = SUL([])
        with self._fake_scapy():
            with self.assertRaisesRegex(ValueError, 'not a supported'):
                mod.send_and_wait_for_passkey_response(sul, 'll_enc_req_pkt', timeout_seconds=.05)
        self.assertEqual(sul.driver.sent, [])


if __name__ == '__main__':
    unittest.main()
