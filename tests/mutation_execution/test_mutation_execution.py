"""Offline tests: no API, hardware, BLE transmissions, or historical data writes."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    import sys
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


pre = load("mutation_execution_isolated", ROOT / "srcs/Test_Seq_Generation/mutation_execution.py")
report = load("summarize_mutation_execution_isolated", ROOT / "scripts/summarize_mutation_execution.py")


class TestMutationPreflight(unittest.TestCase):
    def setUp(self):
        self.seed = ["pairing_request_pkt", "SM_Hdr", "sm_command", "0e"]

    def test_valid_xml_mutation_keeps_original_bytes(self):
        result = pre.validate_field_mutation(self.seed, "8")
        self.assertTrue(result.ready)
        self.assertEqual(result.value_bytes, bytes.fromhex("0e"))
        self.assertEqual(result.bit_length, 8)

    def test_missing_xml_packet_never_reaches_transmission(self):
        x = pre.validate_field_mutation(self.seed, "Packet not found: SM_Hdr")
        self.assertFalse(x.ready)
        self.assertEqual(x.reason, "xml_packet_missing")

    def test_missing_xml_field(self):
        x = pre.validate_field_mutation(self.seed, "Field sm_command not found in packet SM_Hdr")
        self.assertEqual(x.reason, "xml_field_missing")

    def test_width_violation_preserves_existing_skip_semantics(self):
        x = pre.validate_field_mutation(self.seed, "3")
        self.assertEqual(x.reason, "mutation_exceeds_xml_width")

    def test_intentional_invalid_but_in_width_value_not_filtered(self):
        seed = self.seed[:3] + ["ff"]
        x = pre.validate_field_mutation(seed, "8")
        self.assertTrue(x.ready)  # No Bluetooth semantic validation in preflight

    def test_hex_format_and_seed_shape(self):
        self.assertEqual(pre.validate_field_mutation(self.seed[:3] + ["GG"], 8).reason, "mutation_invalid_hex")
        self.assertEqual(pre.validate_field_mutation(self.seed[:2], 8).reason, "malformed_seed")

    def test_invalid_width(self):
        self.assertEqual(pre.validate_field_mutation(self.seed, "n/a").reason, "xml_invalid_field_width")
        self.assertEqual(pre.validate_field_mutation(self.seed, 0).reason, "xml_invalid_field_width")


class TestExecutionSidecar(unittest.TestCase):
    def test_nontransmitted_skip_is_saved_and_separate_from_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "mutations.jsonl"
            events = Path(str(legacy) + ".execution.jsonl")
            pre.append_execution_event(events, candidate_index=85, branch="field", pairing_type="sc",
                                       pairing_step=3, mutation=["pairing_request_pkt", "SM_Pairing_Request", "oob", "01"],
                                       status="skipped", reason="xml_packet_missing", transmission="not_attempted")
            self.assertFalse(legacy.exists())
            row = json.loads(events.read_text().strip())
            self.assertEqual(row["candidate_id"], "field:85")
            self.assertEqual(row["transmission"], "not_attempted")

    def test_summary_matches_executed_records_and_keeps_skipped_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "mutations.jsonl"
            events = Path(str(legacy) + ".execution.jsonl")
            pre.append_execution_event(events, candidate_index=1, branch="field", pairing_type="sc",
                                       pairing_step=1, mutation=["pkt", "layer", "field", "01"],
                                       status="skipped", reason="xml_packet_missing", transmission="not_attempted")
            pre.append_execution_event(events, candidate_index=2, branch="field", pairing_type="sc",
                                       pairing_step=1, mutation=["pkt", "layer", "field", "ff"],
                                       status="executed", reason="result_recorded", transmission="attempted")
            legacy.write_text(json.dumps({"log": 2, "mutation_step": 1, "fuzz_result": "response"}) + "\n")
            summary = report.summarize(report.read_jsonl(events), report.read_jsonl(legacy))
            self.assertEqual(summary["status_counts"], {"executed": 1, "skipped": 1})
            self.assertEqual(summary["legacy_results"], 1)
            self.assertEqual(summary["accounting_errors"], [])

    def test_summary_detects_missing_executed_legacy_result(self):
        res = report.summarize([{"branch": "field", "candidate_index": 2, "status": "executed"}], [])
        self.assertTrue(res["accounting_errors"])

    def test_summary_detects_duplicate_legacy(self):
        events = [{"branch": "field", "candidate_index": 1, "status": "executed"}]
        rows = [{"log": 1, "mutation_step": 1, "fuzz_result": "r"}, {"log": 1, "mutation_step": 1, "fuzz_result": "r"}]
        self.assertTrue(report.summarize(events, rows)["accounting_errors"])


if __name__ == "__main__":
    unittest.main()
