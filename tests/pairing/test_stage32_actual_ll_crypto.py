"""Verifies *inherited* LL_ENC against Bluetooth Core sample-data vectors.

Runs with BSFuzz_env where Scapy and PyCryptodome are installed. If either is
unavailable in a documentation-only build environment, tests explicitly skip.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for folder in (ROOT, ROOT / 'libs', ROOT / 'libs' / 'boofuzz'):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
try:
    from BSFuzz.libs.ble_decrypter.utils.ll_enc import LL_ENC
except ImportError as exc:
    LL_ENC = None
    IMPORT_ERROR = str(exc)
else:
    IMPORT_ERROR = ''

@unittest.skipIf(LL_ENC is None, 'Real inherited LL_ENC dependencies unavailable: ' + IMPORT_ERROR)
class TestActualInheritedEncryption(unittest.TestCase):
    def make_cipher(self):
        enc = LL_ENC(access_address=0xddccbbaa, role=1)
        enc.set_ltk(bytes.fromhex('4c68384139f574d836bcf34e9dfb01bf'))
        enc.set_skdm(bytes.fromhex('1302f1e0dfcebdac'))
        enc.set_skds(bytes.fromhex('7968574635241302'))
        enc.set_ivm(bytes.fromhex('24abdcba'))
        enc.set_ivs(bytes.fromhex('bebaafde'))
        enc.generate_skd()
        enc.generate_iv()
        enc.calculate_sk()
        return enc

    def test_actual_session_key_matches_spec(self):
        enc = self.make_cipher()
        self.assertEqual(enc.get_sk().hex(), '99ad1b5226a37e3e058e3b8e27c2c666')

    def test_actual_central_encryption_and_mic_match_spec(self):
        enc = self.make_cipher()
        raw = bytes.fromhex('aabbccdd0f0106000000')
        wire = enc.ll_encrypted(raw)
        self.assertEqual(wire[6:-3].hex(), '9fcda7f448')

    def test_actual_responder_decryption_verifies_mic(self):
        enc = self.make_cipher()
        wire = bytes.fromhex('aabbccdd0705a34c13a415000000')
        clear = enc.ll_decrypted(wire)
        self.assertIsNotNone(clear)
        self.assertEqual(clear[6:-3], bytes.fromhex('06'))

if __name__ == '__main__':
    unittest.main()
