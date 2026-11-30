"""Run both entrypoint bootstrap paths without BLE hardware or API keys."""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestEntrypointImports(unittest.TestCase):
    def test_direct_discovery_script_from_other_cwd(self):
        # Executes the actual script, not a copied bootstrap snippet.
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(ROOT / 'scripts/check_ble_discovery.py'),
                 '--check-bootstrap'],
                cwd=directory, capture_output=True, text=True, timeout=10,
                env={**os.environ, 'PYTHONPATH': ''},
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('IMPORT BOOTSTRAP PASS', result.stdout)

    def test_BSFuzz_resolves_original_nested_modules_from_other_cwd(self):
        code = """
import importlib.util
import sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
import BSFuzz
assert Path(BSFuzz.__path__[0]).resolve() == root
for module in (
    'BSFuzz.libs.driver.NRF52_dongle',
    'BSFuzz.srcs.Config_File.Esp32.config',
    'BSFuzz.srcs.Send_Packet.AutoDiscovery',
    'BSFuzz.srcs.Send_Packet.Bluetooth_SUL',
):
    spec = importlib.util.find_spec(module)
    assert spec is not None, module
    assert Path(spec.origin).resolve().is_relative_to(root), module
print('NAMESPACE PASS')
"""
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, '-c', code, str(ROOT)],
                cwd=directory, capture_output=True, text=True, timeout=10,
                env={**os.environ, 'PYTHONPATH': ''},
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('NAMESPACE PASS', result.stdout)

    def test_main_fuzzer_bootstraps_root_before_original_imports(self):
        # Importing ble_fuzzing.py itself would open the dongle and start fuzzing.
        # Check its bootstrap order without causing those hardware side effects.
        entry = (ROOT / 'srcs/ble_fuzzing.py').read_text(encoding='utf-8')
        ast.parse(entry)
        self.assertIn('_root_sys.path.insert(0, str(_RootPath(__file__).resolve().parents[1]))', entry)
        self.assertLess(entry.index('_root_sys.path.insert'), entry.index('from BSFuzz.'))
        self.assertIn('"/libs/"', entry)
        self.assertTrue((ROOT / 'BSFuzz/__init__.py').is_file())


if __name__ == '__main__':
    unittest.main()
