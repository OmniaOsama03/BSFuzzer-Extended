"""Tests for conservative Just Works host-RX plus device-event coverage."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('jw3310', ROOT / 'scripts' / 'review_stage3310_justworks_trace.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

CENTRAL = 'c2:91:7b:34:8a:15'
HOST = '''BLE link established
SC pairing response accepted; continuing automatically.
RX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_Public_Key
RX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_Confirm
RX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_Random
Peer confirm verified.
RX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_DHKey_Check
Both DHKey checks verified.
RX BTLE / BTLE_DATA / BTLE_CTRL / LL_ENC_RSP
RX BTLE / BTLE_DATA / BTLE_CTRL / LL_START_ENC_RSP
SUCCESS: LE Secure Connections encryption handshake completed!
Checking for post-encryption messages (and allowing the DUT to finish pairing)...
Check ESP32 COM13 monitor for a NEW 'Pairing successfully' message for c2:91:7b:34:8a:15
'''
DEVICE = '''I (11) SEC_GATTS_DEMO: Connected, conn_id 0, remote c2:91:7b:34:8a:15
I (12) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr c2:91:7b:34:8a:15
I (13) SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND
I (14) SEC_GATTS_DEMO: Disconnected, remote c2:91:7b:34:8a:15, reason 0x22
'''

class TestJustWorksTrace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.host = Path(self.tmp.name) / 'host.log'
        self.esp = Path(self.tmp.name) / 'esp.log'
        self.host.write_text(HOST)
        self.esp.write_text(DEVICE)

    def check(self):
        return MODULE.review(self.host, self.esp, CENTRAL)

    def test_full_reference_has_seven_strict_host_states_six_edges(self):
        out = self.check()
        self.assertEqual(out['covered_states'], 9)
        self.assertEqual(out['covered_transitions'], 6)
        self.assertEqual(out['model_id'], 'LE_SC_pairing_union_v1')
        self.assertFalse(out['final_comparative_coverage_valid'])
        self.assertNotIn('phase3_key_distribution', out['state_ids'])
        self.assertNotIn('host_complete', out['state_ids'])

    def test_missing_peer_random_rejected(self):
        self.host.write_text(HOST.replace('RX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_Random\n', ''))
        with self.assertRaisesRegex(ValueError, 'random'):
            self.check()

    def test_only_tx_dhkey_does_not_count(self):
        self.host.write_text(HOST.replace('RX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_DHKey_Check', 'TX BTLE / BTLE_DATA / L2CAP_Hdr / SM_Hdr / SM_DHKey_Check'))
        with self.assertRaisesRegex(ValueError, 'dhkey_rx'):
            self.check()

    def test_out_of_order_crypto_check_rejected(self):
        self.host.write_text(HOST.replace('Peer confirm verified.\n', '').replace('Both DHKey checks verified.', 'Both DHKey checks verified.\nPeer confirm verified.'))
        with self.assertRaisesRegex(ValueError, 'dhkey_rx|dhkey_verified'):
            self.check()

    def test_wrong_address_rejected(self):
        with self.assertRaisesRegex(ValueError, 'central'):
            MODULE.review(self.host, self.esp, 'bb:bb:bb:bb:bb:bb')

    def test_passkey_target_not_justworks(self):
        self.esp.write_text(DEVICE.replace('Authentication complete', 'Passkey notify, passkey 123456\nI (12) SEC_GATTS_DEMO: Authentication complete'))
        with self.assertRaisesRegex(ValueError, 'Passkey'):
            self.check()

    def test_no_esp_success_rejected(self):
        self.esp.write_text(DEVICE.replace('Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND', 'Pairing failed, reason 0x63'))
        with self.assertRaisesRegex(ValueError, 'successful'):
            self.check()

    def test_fresh_single_link_required(self):
        self.host.write_text(HOST + '\nBLE link established\n')
        with self.assertRaisesRegex(ValueError, 'exactly one'):
            self.check()

    def test_no_message_binding_rejected(self):
        self.host.write_text(HOST.replace('Check ESP32 COM13 monitor for a NEW', 'Check firmware for a NEW'))
        with self.assertRaisesRegex(ValueError, 'binding'):
            self.check()

if __name__ == '__main__': unittest.main()
