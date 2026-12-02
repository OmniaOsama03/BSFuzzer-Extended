"""Offline result-correlation tests; no ESP32, no radio."""
import importlib.util
import unittest
from pathlib import Path

PATH = Path(__file__).resolve().parents[2] / 'scripts/verify_stage32_device_log.py'
spec = importlib.util.spec_from_file_location('stage32_device_verifier', PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
CENTRAL = 'e5:49:71:21:cf:53'
HOST = {'status': 'host_complete_device_unverified',
        'central_address_for_esp32_correlation': CENTRAL}
LOG = (f'I (1281) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr {CENTRAL}\n'
       'I (1282) SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_MITM_BOND\n')

class TestDeviceCorrelation(unittest.TestCase):
    def test_correct_address_and_mode_needed(self):
        self.assertTrue(mod.verify(HOST, LOG, evidence_sha256='abc')['verified'])

    def test_no_address_match_fails(self):
        self.assertFalse(mod.verify(HOST, LOG.replace(CENTRAL, 'aa:bb:cc:dd:ee:ff'),
                                    evidence_sha256='abc')['verified'])

    def test_mitm_absent_fails(self):
        self.assertFalse(mod.verify(HOST, LOG.replace('SC_MITM_BOND', 'SC_BOND'),
                                    evidence_sha256='abc')['verified'])

    def test_prior_success_unrelated_to_auth_event_fails(self):
        misplaced = ('I (12) SEC_GATTS_DEMO: Pairing successfully, auth_mode '
                     'ESP_LE_AUTH_REQ_SC_MITM_BOND\n' +
                     LOG.splitlines()[0] + '\n')
        self.assertFalse(mod.verify(HOST, misplaced, evidence_sha256='abc')['verified'])

    def test_duplicate_auth_event_fails(self):
        self.assertFalse(mod.verify(HOST, LOG + LOG, evidence_sha256='abc')['verified'])

    def test_incomplete_host_fails(self):
        host = dict(HOST, status='failed')
        self.assertFalse(mod.verify(host, LOG, evidence_sha256='abc')['verified'])

if __name__ == '__main__':
    unittest.main()
