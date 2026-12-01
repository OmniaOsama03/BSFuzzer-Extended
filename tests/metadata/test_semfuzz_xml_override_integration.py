"""Confirm the real Fuzz_Session.__init__ selects the runtime XML, offline."""
import ast
import importlib.util
import hashlib
import json
import logging
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SEL = ROOT / 'srcs/Test_Seq_Generation/xml_metadata_selection.py'
spec = importlib.util.spec_from_file_location('xml_selection_integration_module', SEL)
selector = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = selector
spec.loader.exec_module(selector)


class ModelStub:
    def __init__(self, _provider):
        self.settings = None
    def update_config(self, settings):
        self.settings = settings
    def get_llm(self):
        return object()


def test_class():
    source = ROOT / 'srcs/Test_Seq_Generation/SemFuzz.py'
    tree = ast.parse(source.read_text(encoding='utf-8'))
    node = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Fuzz_Session')
    scope = {
        'Bluetooth_SUL': object,
        'logging': logging,
        'json': json,
        'ModelConfig': ModelStub,
        'expand_project_paths': lambda x: x,
        'select_xml_metadata': selector.select_xml_metadata,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(source), 'exec'), scope)
    return scope['Fuzz_Session']


class TestActualSessionSelection(unittest.TestCase):
    def test_inherited_width_precheck_receives_explicitly_selected_xml(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            orig = base / 'original.xml'
            cand = base / 'candidate.xml'
            orig.write_text('<root><packet name="SM_Hdr"/></root>', encoding='utf-8')
            cand.write_text('<root><packet name="SM_Pairing_Request"/></root>', encoding='utf-8')
            digest = hashlib.sha256(cand.read_bytes()).hexdigest()
            conf = base / 'config.json'
            conf.write_text(json.dumps({
                'llm': {'model_provider': 'grok', 'model': 'grok-3', 'temperature': 0},
                'semfuzz': {
                    'xml_file_path': str(orig),
                    'field_seed_file_path': str(base / 'grok/field.json'),
                    'inner_field_seed_file_path': str(base / 'grok/inner.json'),
                    'state_seed_file_path': str(base / 'grok/state.json')
                }
            }), encoding='utf-8')
            cls = test_class()
            with patch.dict(os.environ, {
                'BSFUZZ_XML_PATH': str(cand), 'BSFUZZ_XML_SHA256': digest
            }, clear=False):
                obj = cls(sul=object(), config_file=str(conf), pairing_type='sc',
                          output_file_path=str(base / 'out.jsonl'))
            self.assertEqual(obj.semfuzz_xml_path, str(cand))
            self.assertEqual(obj.semfuzz_xml_sha256, digest)
            self.assertEqual(obj.semfuzz_xml_source, 'explicit_development_override')
            self.assertEqual(obj.base_path, ['ll_version_ind_pkt', 'll_feature_req_pkt',
                                             'll_length_req_pkt', 'smp_pairing_request_pkt'])
            self.assertEqual(orig.read_text(), '<root><packet name="SM_Hdr"/></root>')


if __name__ == '__main__':
    unittest.main()
