import tempfile
import unittest
from pathlib import Path
from scripts.review_stage339_justworks_esp32 import review
from srcs.Test_Seq_Generation.pairing_coverage_model import CoverageTracker

ADDR='aa:bb:cc:dd:ee:ff'
class TestJustWorksEvidence(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.file=Path(t.name)/'esp32.log'
    def run_case(self,*lines):
        self.file.write_text('\n'.join(lines)+'\n')
        return review(self.file,ADDR)
    def test_success_credits_only_device_proven_states(self):
        a=self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
            'I (2) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr '+ADDR,
            'I (3) SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND',
            'I (4) SEC_GATTS_DEMO: Disconnected, remote '+ADDR+', reason 0x22')
        self.assertEqual(a['device_result'],'SUCCESS')
        self.assertEqual(a['covered_states'],3)
        self.assertEqual(a['covered_transitions'],0)
        self.assertEqual(a['denominator_states'],CoverageTracker('sc_passkey').report()['denominator_states'])
        self.assertEqual(a['shared_core_denominator_states'],CoverageTracker('sc_passkey').report()['shared_core_denominator_states'])
        self.assertNotIn('passkey_20_verified',a['state_ids'])
        self.assertFalse(a['final_comparative_coverage_valid'])
    def test_failed_pairing_never_credited_success(self):
        a=self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
            'I (2) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr '+ADDR,
            'I (3) SEC_GATTS_DEMO: Pairing failed, reason 0x51')
        self.assertIn('pairing_failed',a['state_ids']);self.assertNotIn('device_auth_success',a['state_ids'])
        self.assertEqual(a['covered_transitions'],0)
    def test_mitm_mode_rejected(self):
        with self.assertRaisesRegex(ValueError,'Not SC Just Works'):
            self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
                'I (2) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr '+ADDR,
                'I (3) SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_MITM_BOND')
    def test_passkey_event_rejected(self):
        with self.assertRaisesRegex(ValueError,'Passkey event'):
            self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
                'I (2) SEC_GATTS_DEMO: Passkey notify, passkey 123456')
    def test_mismatched_identity_does_not_prove_success(self):
        with self.assertRaisesRegex(ValueError,'same-central'):
            self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
                'I (2) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr 11:22:33:44:55:66',
                'I (3) SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND')
    def test_wrong_or_duplicate_connection_rejected(self):
        with self.assertRaisesRegex(ValueError,'Expected one fresh'):
            self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote 11:22:33:44:55:66')
        with self.assertRaisesRegex(ValueError,'Expected one fresh'):
            self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
                'I (2) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR)
    def test_incomplete_only_connected(self):
        a=self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR)
        self.assertEqual(a['covered_states'],1);self.assertEqual(a['covered_transitions'],0)
    def test_next_connection_not_borrowed(self):
        a=self.run_case('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote '+ADDR,
             'I (2) SEC_GATTS_DEMO: Connected, conn_id 0, remote 11:22:33:44:55:66',
             'I (3) SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr '+ADDR,
             'I (4) SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND')
        self.assertEqual(a['device_result'],'INCOMPLETE')
if __name__=='__main__':unittest.main()
