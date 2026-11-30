"""Ensure feature wiring doesn't accidentally introduce Passkey Entry."""
import ast
import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))

class TestDiscoveryIntegration(unittest.TestCase):
    def test_original_pairing_mode_is_unchanged(self):
        spec=importlib.util.spec_from_file_location('stage2_config',ROOT/'srcs/Config_File/Esp32/config.py')
        mod=importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_PORT':'/dev/ttyTESTDISCOVERY'}):
            spec.loader.exec_module(mod)
        self.assertEqual(mod.device['pairing_type'],'sc')
        self.assertEqual(mod.device['packet_layer'],1)
        self.assertEqual(mod.device['port_name'],'/dev/ttyTESTDISCOVERY')
        self.assertTrue(mod.device['auto_discover'])
        self.assertEqual(mod.device['target_service_uuid16'],0x180D)

    def test_opt_in_disabled_by_default(self):
        spec=importlib.util.spec_from_file_location('stage2_default_config',ROOT/'srcs/Config_File/Esp32/config.py')
        mod=importlib.util.module_from_spec(spec)
        with patch.dict(os.environ,{'BSFUZZ_AUTO_DISCOVER':'0'}):spec.loader.exec_module(mod)
        self.assertFalse(mod.device['auto_discover'])

    def test_dongle_opened_once_and_refresh_only_before_connection(self):
        entry=(ROOT/'srcs/ble_fuzzing.py').read_text()
        sul=(ROOT/'srcs/Send_Packet/Bluetooth_SUL.py').read_text()
        ast.parse(entry);ast.parse(sul)
        self.assertEqual(entry.count('NRF52Dongle('),1)
        self.assertIn('auto_discover_fn=',entry)
        self.assertIn('self.auto_discover_fn(self.advertiser_address, self.rat)',sul)
        self.assertNotIn('from BLESFuzz.',sul)
        self.assertNotIn('import Semantic.',sul)

if __name__=='__main__':unittest.main()
