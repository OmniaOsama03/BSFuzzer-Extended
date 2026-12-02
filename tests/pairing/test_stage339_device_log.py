"""ESP32 serial-file correlation uses only NEW same-case bytes, not stale logs."""
import tempfile
from pathlib import Path
import unittest
from scripts.stage339_esp32_evidence import beginning,matching_event,observations_since

class TestESP32SerialCapture(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.log=Path(t.name)/'monitor.log'
        self.log.write_text('I (1) SEC_GATTS_DEMO: Connected, conn_id 0, remote 11:22:33:44:55:66\n')

    def test_no_old_event_reuse_and_correct_new_mac(self):
        start=beginning(self.log)
        self.assertIsNone(matching_event(self.log,start,'11:22:33:44:55:66'))
        with self.log.open('a') as f:
            f.write('I (2) SEC_GATTS_DEMO: Connected, conn_id 0, remote aa:bb:cc:dd:ee:ff\n')
            f.write('W (3) BT_BTM: Deleting unpaired device AA:BB:CC:DD:EE:FF\n')
        event=matching_event(self.log,start,'aa:bb:cc:dd:ee:ff')
        self.assertEqual(event['event_kind'],'application_connected')
        self.assertEqual(event['device_observed_central_address'],'aa:bb:cc:dd:ee:ff')
        self.assertEqual(event['device_log_verified_by'],
                         'append_only_external_serial_file_operator_configured')

    def test_missing_address_does_not_pass(self):
        start=beginning(self.log)
        with self.log.open('a') as f:f.write('W (4) BT_HCI: hci cmd send: disconnect: hdl 0x0\n')
        self.assertIsNone(matching_event(self.log,start,'aa:bb:cc:dd:ee:ff'))

    def test_log_truncate_is_stop_not_false_correlated(self):
        offset=beginning(self.log)
        self.log.write_text('')
        with self.assertRaises(ValueError):observations_since(self.log,offset)

if __name__=='__main__':unittest.main()
