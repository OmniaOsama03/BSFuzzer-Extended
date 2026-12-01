"""Offline tests: run with `python -m unittest discover -s tests/audit -v`."""
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "audit_mutation_dataset.py"
spec = importlib.util.spec_from_file_location("audit_mutation_dataset", SCRIPT)
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


class MutationAuditTests(unittest.TestCase):
    def setUp(self):
        self.xml = {
            "SM_Hdr": {"sm_command": "8"},
            "SM_Pairing_Response": {"iocap": "8"},
        }
        self.data = {"pairing_request_pkt": [
            ["pairing_request_pkt", "SM_Hdr", "sm_command", "01"],
            ["pairing_request_pkt", "SM_Pairing_Request", "iocap", "00"],
            ["pairing_request_pkt", "SM_Hdr", "sm_command", "1234"],
            ["pairing_request_pkt", "SM_Hdr", "sm_command", "ZZ"],
        ]}

    def test_extract_real_pairing_paths_from_source(self):
        if a.FUZZ_SOURCE.exists():
            source = a.FUZZ_SOURCE.read_text(encoding="utf-8")
        else:
            source = """
class Fuzz_Session:
    def __init__(self):
        self.base_sc = ["ll_version_ind_pkt", "smp_pairing_request_pkt"]
        self.base_legency = ["smp_pairing_request_pkt"]
        self.base_sc_passkey = ["smp_pairing_request_pkt"] + ["smp_pairing_confirm_pkt", "smp_pairing_random_pkt"] * 20
"""
        paths = a.pairing_paths_from_source(source)
        self.assertEqual(paths["sc"][-1], "smp_pairing_request_pkt")
        self.assertEqual(paths["sc_passkey"].count("smp_pairing_confirm_pkt"), 20)
        self.assertEqual(paths["sc_passkey"].count("smp_pairing_random_pkt"), 20)

    def test_missing_xml_packet_is_not_silently_renamed(self):
        status, bits = a.check_xml("SM_Pairing_Request", "iocap", "00", self.xml)
        self.assertEqual((status, bits), ("xml_packet_missing", None))
        self.assertEqual(a.check_xml("SM_Pairing_Response", "iocap", "00", self.xml), ("xml_precheck_ok", 8))

    def test_value_and_width_errors_are_distinct(self):
        self.assertEqual(a.check_xml("SM_Hdr", "sm_command", "1234", self.xml)[0], "value_exceeds_xml_width")
        self.assertEqual(a.check_xml("SM_Hdr", "sm_command", "ZZ", self.xml)[0], "value_invalid_hex")

    def test_order_and_index_mirror_field_loop(self):
        rows = a.audit_candidates(self.data, ["ll_version_ind_pkt", "smp_pairing_request_pkt"], self.xml)
        self.assertEqual([r["candidate_index"] for r in rows], [1, 2, 3, 4])
        self.assertEqual(rows[0]["precheck_outcome"], "reaches_packet_construction")
        self.assertEqual(rows[1]["precheck_outcome"], "likely_unhandled_metadata_error")
        self.assertEqual(rows[2]["precheck_outcome"], "skipped_by_original_width_check")
        self.assertEqual(rows[3]["precheck_outcome"], "likely_unhandled_metadata_error")

    def test_resume_and_block_matches_original_precheck(self):
        rows = a.audit_candidates(self.data, ["smp_pairing_request_pkt"], self.xml, resume_from=2,
                                  blocked={("pairing_request_pkt", "SM_Hdr", "sm_command")})
        self.assertEqual(rows[0]["precheck_outcome"], "before_resume_point")
        self.assertEqual(rows[1]["precheck_outcome"], "likely_unhandled_metadata_error")
        self.assertEqual(rows[2]["precheck_outcome"], "blocked_by_config")

    def test_optional_scapy_check_does_not_invent_missing_fields(self):
        scapy = {"SM_Hdr": {"sm_command"}}
        rows = a.audit_candidates(self.data, ["smp_pairing_request_pkt"], self.xml, scapy_fields=scapy)
        self.assertEqual(rows[1]["scapy_check"], "scapy_layer_missing")
        self.assertEqual(rows[0]["scapy_check"], "scapy_field_found")

    def test_repeated_passkey_packet_instances_not_deduped(self):
        rows = a.audit_candidates(self.data, ["smp_pairing_request_pkt", "smp_pairing_request_pkt"], self.xml)
        self.assertEqual(len(rows), 8)
        self.assertEqual(rows[0]["candidate_index"], 1)
        self.assertEqual(rows[-1]["candidate_index"], 8)


if __name__ == "__main__":
    unittest.main()
