"""Tests for non-destructive, provenance-tracked metadata supplementation."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from build_metadata_candidate import build_candidate
from audit_mutation_dataset import xml_field_map


class MetadataCandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)

    def fixture(self, wrong_backing=False):
        # Synthetic two-step pairing path to exercise the exact active-loop
        # enumeration without relying on Bluetooth hardware or network.
        original = self.work / "original.xml"
        original.write_text('<protocol><packet name="SM_Hdr"><field name="sm_command"><field_bit_length>8</field_bit_length></field></packet></protocol>')
        supplement = self.work / "backup.xml"
        name = "SM_Pairing_Request" if not wrong_backing else "Missing_Layer"
        supplement.write_text(f'<protocol><packet name="SM_Hdr"><field name="sm_command"><field_bit_length>7</field_bit_length></field></packet><packet name="{name}"><field name="oob"><field_bit_length>8</field_bit_length></field></packet></protocol>')
        seeds = self.work / "seeds.json"
        seeds.write_text(json.dumps({"pairing_request_pkt": [["pairing_request_pkt", "SM_Pairing_Request", "oob", "01"]]}))
        fuzzer = self.work / "SemFuzz.py"
        fuzzer.write_text('class Fuzz_Session:\n def __init__(self):\n  self.base_sc = ["smp_pairing_request_pkt"]\n  self.base_sc_passkey = ["smp_pairing_request_pkt"]\n  self.base_legency = ["smp_pairing_request_pkt"]\n')
        return original, supplement, seeds, fuzzer

    def test_augments_only_missing_layer(self):
        old, new, seeds, fuzz = self.fixture()
        report = build_candidate(old, new, seeds, fuzz, self.work / "out")
        merged = xml_field_map(self.work / "out/merged_augmented_candidate.xml")
        self.assertEqual(merged["SM_Hdr"]["sm_command"], "8")
        self.assertEqual(merged["SM_Pairing_Request"]["oob"], "8")
        self.assertEqual(report["static_audit_after"]["sc"], {"xml_precheck_ok": 1})
        self.assertEqual(len(report["overlap_conflicts_not_applied"]), 1)

    def test_does_not_overwrite_existing_output(self):
        old, new, seeds, fuzz = self.fixture()
        output = self.work / "out"
        output.mkdir()
        (output / "sentinel.txt").write_text("original")
        with self.assertRaises(FileExistsError):
            build_candidate(old, new, seeds, fuzz, output)
        self.assertEqual((output / "sentinel.txt").read_text(), "original")

    def test_missing_source_layer_fails_before_writing(self):
        old, new, seeds, fuzz = self.fixture(wrong_backing=True)
        with self.assertRaises(ValueError):
            build_candidate(old, new, seeds, fuzz, self.work / "out")
        self.assertFalse((self.work / "out").exists())

    def test_source_files_untouched(self):
        old, new, seeds, fuzz = self.fixture()
        before = [p.read_bytes() for p in (old, new, seeds, fuzz)]
        build_candidate(old, new, seeds, fuzz, self.work / "out")
        after = [p.read_bytes() for p in (old, new, seeds, fuzz)]
        self.assertEqual(before, after)

    def test_current_project_metadata_recovery(self):
        # Regression check for the actual repository, still without BLE.
        xml_original = ROOT / "data/sem_seed/merged.xml"
        xml_supplement = ROOT / "data/sem_seed/merged copy.xml"
        seeds = ROOT / "data/sem_seed/grok/field_semseed_parse_deduplicated.json"
        fuzzer = ROOT / "srcs/Test_Seq_Generation/SemFuzz.py"
        if not all(p.is_file() for p in (xml_original, xml_supplement, seeds, fuzzer)):
            self.skipTest("Repository metadata fixture not present")
        report = build_candidate(xml_original, xml_supplement, seeds, fuzzer, self.work / "out", ROOT / "data/sem_seed/smp_layer.xml")
        for mode in ("sc", "sc_passkey"):
            self.assertGreater(report["static_audit_before"][mode].get("xml_packet_missing", 0), 0)
            self.assertEqual(report["static_audit_after"][mode].get("xml_packet_missing", 0), 0)
            self.assertEqual(report["static_audit_after"][mode].get("xml_field_missing", 0), 0)
        self.assertTrue(report["all_existing_layer_field_widths_preserved"])
        mismatches = {(x["layer"], x["field"]) for x in report["supplement_vs_secondary_disagreements"]}
        self.assertIn(("SM_Pairing_Request", "initiator_key_distribution"), mismatches)
        self.assertIn(("SM_Pairing_Request", "responder_key_distribution"), mismatches)


if __name__ == "__main__":
    unittest.main()
