"""Offline checks of the *actual* XML selection helper. No hardware/API calls."""
import importlib.util
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'srcs/Test_Seq_Generation/xml_metadata_selection.py'
spec = importlib.util.spec_from_file_location('xml_metadata_selection_test_module', SRC)
selector = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = selector
spec.loader.exec_module(selector)

XML_A = '<root><packet name="SM_Hdr"><field name="sm_command"><field_bit_length>8</field_bit_length></field></packet></root>'
XML_B = '<root><packet name="SM_Pairing_Request"><field name="oob"><field_bit_length>8</field_bit_length></field></packet></root>'


class TestXMLSelection(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.base = Path(self.dir.name)
        self.original = self.base / 'original.xml'
        self.override = self.base / 'candidate.xml'
        self.original.write_text(XML_A, encoding='utf-8')
        self.override.write_text(XML_B, encoding='utf-8')
        self.sha = hashlib.sha256(self.override.read_bytes()).hexdigest()

    def test_default_uses_unchanged_original_config(self):
        x = selector.select_xml_metadata(self.original, environ={})
        self.assertEqual(Path(x.path), self.original)
        self.assertEqual(x.source, 'original_config')
        self.assertEqual(x.sha256, hashlib.sha256(self.original.read_bytes()).hexdigest())

    def test_explicit_override_requires_hash_and_uses_selected_bytes(self):
        x = selector.select_xml_metadata(self.original, environ={
            'BSFUZZ_XML_PATH': str(self.override), 'BSFUZZ_XML_SHA256': self.sha
        })
        self.assertEqual(x.source, 'explicit_development_override')
        self.assertEqual(Path(x.path), self.override)
        self.assertEqual(x.sha256, self.sha)
        self.assertEqual(self.original.read_text(), XML_A)

    def test_mismatched_or_missing_hash_never_falls_back_silently(self):
        with self.assertRaisesRegex(ValueError, 'BOTH'):
            selector.select_xml_metadata(self.original, environ={'BSFUZZ_XML_PATH': str(self.override)})
        with self.assertRaisesRegex(ValueError, 'BOTH'):
            selector.select_xml_metadata(self.original, environ={'BSFUZZ_XML_SHA256': self.sha})
        with self.assertRaisesRegex(ValueError, 'does not match'):
            selector.select_xml_metadata(self.original, environ={
                'BSFUZZ_XML_PATH': str(self.override), 'BSFUZZ_XML_SHA256': '0' * 64
            })

    def test_mutated_candidate_is_refused(self):
        self.override.write_text(XML_A, encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'does not match'):
            selector.select_xml_metadata(self.original, environ={
                'BSFUZZ_XML_PATH': str(self.override), 'BSFUZZ_XML_SHA256': self.sha
            })

    def test_relative_path_and_blank_override_refused(self):
        with self.assertRaisesRegex(ValueError, 'absolute'):
            selector.select_xml_metadata(self.original, environ={
                'BSFUZZ_XML_PATH': 'candidate.xml', 'BSFUZZ_XML_SHA256': self.sha
            })
        with self.assertRaisesRegex(ValueError, 'must not be empty'):
            selector.select_xml_metadata(self.original, environ={
                'BSFUZZ_XML_PATH': '', 'BSFUZZ_XML_SHA256': self.sha
            })

    def test_missing_file_and_invalid_xml_refused(self):
        with self.assertRaises(FileNotFoundError):
            selector.select_xml_metadata(self.original, environ={
                'BSFUZZ_XML_PATH': str(self.base / 'missing.xml'), 'BSFUZZ_XML_SHA256': self.sha
            })
        self.override.write_text('<xml><broken>', encoding='utf-8')
        sha = hashlib.sha256(self.override.read_bytes()).hexdigest()
        with self.assertRaises(Exception):
            selector.select_xml_metadata(self.original, environ={
                'BSFUZZ_XML_PATH': str(self.override), 'BSFUZZ_XML_SHA256': sha
            })

    def test_original_xml_not_modified_by_selection(self):
        original = self.original.read_bytes()
        selector.select_xml_metadata(self.original, environ={
            'BSFUZZ_XML_PATH': str(self.override), 'BSFUZZ_XML_SHA256': self.sha
        })
        self.assertEqual(self.original.read_bytes(), original)

if __name__ == '__main__':
    unittest.main()
