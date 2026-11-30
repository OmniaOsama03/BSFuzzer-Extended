"""Stage 1: portable path configuration without hardware or cloud APIs."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from project_paths import PROJECT_ROOT, expand_project_paths, load_project_config, project_path


class TestPortablePaths(unittest.TestCase):
    def test_root_does_not_depend_on_cwd(self):
        self.assertEqual(PROJECT_ROOT, ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                self.assertEqual(Path(project_path('config/semfuzz_config.json')), ROOT / 'config/semfuzz_config.json')
            finally:
                os.chdir(previous)

    def test_json_paths_resolve_without_hardcoded_home(self):
        for path in sorted((ROOT / 'config').glob('*.json')):
            text = path.read_text(encoding='utf-8')
            data = load_project_config(path)
            self.assertIsInstance(data, dict)
            self.assertNotIn('/home/yangting/',text)
            self.assertNotIn('/home/silver/',text)
            def walk(obj):
                if isinstance(obj, dict):
                    for val in obj.values(): walk(val)
                elif isinstance(obj, list):
                    for val in obj: walk(val)
                elif isinstance(obj, str) and obj.startswith(str(ROOT)):
                    self.assertTrue(obj.startswith(str(ROOT) + '/'))
            walk(data)

    def test_dont_expand_model_provider_placeholder(self):
        value=expand_project_paths({'key':'${PROJECT_ROOT}/data/sem_seed/${model_provider}/x.json'})['key']
        self.assertEqual(value, str(ROOT / 'data/sem_seed/${model_provider}/x.json'))

    def test_hardware_defaults_not_changed(self):
        p=ROOT/'srcs/Config_File/Esp32/config.py'
        spec=importlib.util.spec_from_file_location('test_stage1_config',p)
        mod=importlib.util.module_from_spec(spec)
        with patch.dict(os.environ,{'BSFUZZ_PORT':'/dev/ttySTAGE1'},clear=False):
            spec.loader.exec_module(mod)
        self.assertEqual(mod.device['port_name'],'/dev/ttySTAGE1')
        self.assertEqual(mod.device['packet_layer'],1)
        self.assertEqual(mod.device['pairing_type'],'sc')
        self.assertTrue(Path(mod.device['config_file']).is_absolute())


if __name__ == '__main__':
    unittest.main()
