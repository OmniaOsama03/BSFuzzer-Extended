"""Stage 3 opt-in and source-wiring regression tests without BLE dependencies."""
import ast
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load_device(env):
    with patch.dict(os.environ, env, clear=False):
        cfg = runpy.run_path(str(ROOT / 'srcs/Config_File/Esp32/config.py'))
    return cfg['device'], cfg['fuzz']


def get_semfuzz_class():
    tree=ast.parse((ROOT/'srcs/Test_Seq_Generation/SemFuzz.py').read_text())
    return next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name=='Fuzz_Session')


class IntegrationSmokeTests(unittest.TestCase):
    def test_default_sc_unchanged(self):
        with patch.dict(os.environ, {k:v for k,v in os.environ.items() if k not in
                         ('BSFUZZ_PAIRING_TYPE','BSFUZZ_PACKET_LAYER','BSFUZZ_RESUME_FROM')}, clear=True):
            device,fuzz=load_device({})
        self.assertEqual(device['pairing_type'],'sc')
        self.assertEqual(device['packet_layer'],1)
        self.assertEqual(fuzz['resume_from'],99)

    def test_opt_in_sc_passkey_auto_layer6_and_start0(self):
        with patch.dict(os.environ, {}, clear=True):
            device,fuzz=load_device({'BSFUZZ_PAIRING_TYPE':'sc_passkey'})
        self.assertEqual(device['pairing_type'],'sc_passkey')
        self.assertEqual(device['packet_layer'],6)
        self.assertEqual(fuzz['resume_from'],0)

    def test_sc_passkey_wrong_layer_rejected(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError,'requires'):
                load_device({'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'1'})

    def test_resume_from_can_be_overridden(self):
        with patch.dict(os.environ, {}, clear=True):
            _,fuzz=load_device({'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_RESUME_FROM':'12'})
        self.assertEqual(fuzz['resume_from'],12)

    def test_20_round_pairing_path(self):
        cls=get_semfuzz_class()
        init=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='__init__')
        assign=next(n for n in ast.walk(init) if isinstance(n,ast.Assign) and
                    any(isinstance(t,ast.Attribute) and t.attr=='base_sc_passkey' for t in n.targets))
        path=eval(compile(ast.Expression(assign.value),'<ast>','eval'), {'__builtins__':{}})
        self.assertEqual(path.count('smp_pairing_confirm_pkt'),20)
        self.assertEqual(path.count('smp_pairing_random_pkt'),20)
        self.assertEqual(path[5:45], ['smp_pairing_confirm_pkt','smp_pairing_random_pkt']*20)
        self.assertLess(path.index('smp_pairing_public_key_pkt'),path.index('smp_pairing_confirm_pkt'))

    def test_passkey_wired_without_replacing_discovery(self):
        source=(ROOT/'srcs/ble_fuzzing.py').read_text()
        self.assertIn('passkey_entry=(pairing_type == "sc_passkey")',source)
        self.assertIn('auto_discover_fn=',source)
        self.assertIn('resume_from=config.fuzz["resume_from"]',source)
        sul=(ROOT/'srcs/Send_Packet/Bluetooth_SUL.py').read_text()
        self.assertIn('def pre_sc_passkey(self):',sul)
        self.assertIn('self.auto_discover_fn = auto_discover_fn',sul)

    def test_output_records_identify_repeated_mutation_step(self):
        source=(ROOT/'srcs/Test_Seq_Generation/SemFuzz.py').read_text()
        self.assertEqual(source.count('"mutation_step": end'),2)
        self.assertEqual(source.count('"pairing_type": self.pairing_type'),2)


if __name__=='__main__':
    unittest.main()
