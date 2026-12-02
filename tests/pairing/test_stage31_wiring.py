"""Stage 3.1 wiring invariants; source-level checks do not open a serial port."""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUL = ROOT / "srcs/Send_Packet/Bluetooth_SUL.py"
FUZZER = ROOT / "srcs/Test_Seq_Generation/SemFuzz.py"


def method(tree, class_name, method_name):
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == class_name)
    return next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == method_name)

class WiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sul_src = SUL.read_text()
        cls.fuzz_src = FUZZER.read_text()
        cls.sul_tree = ast.parse(cls.sul_src)
        cls.fuzz_tree = ast.parse(cls.fuzz_src)

    def test_sul_initializers_do_not_finish_pairing_implicitly(self):
        for name in ("pre_response", "pre_no_response"):
            body = ast.get_source_segment(self.sul_src, method(self.sul_tree, "Bluetooth_SUL", name))
            self.assertNotIn("self.pre_sc_passkey()", body)

    def test_original_pre_sc_passkey_is_preserved_as_uninvoked_legacy_helper(self):
        helper = method(self.sul_tree, "Bluetooth_SUL", "pre_sc_passkey")
        self.assertIsNotNone(helper)
        self.assertIn('for _ in range(20):', ast.get_source_segment(self.sul_src, helper))

    def test_field_prefix_uses_sequencing_guard(self):
        body = ast.get_source_segment(self.fuzz_src, method(self.fuzz_tree, "Fuzz_Session", "pre"))
        self.assertIn('if self.pairing_type == "sc_passkey":', body)
        self.assertIn('replay_passkey_prefix(self.sul, path, self.base_sc_passkey)', body)
        self.assertIn('self.sul.pre()', body)  # inherited branches retained

    def test_passkey_does_not_replay_suffix_after_mutated_packet(self):
        body=ast.get_source_segment(self.fuzz_src, method(self.fuzz_tree, "Fuzz_Session", "fuzz"))
        self.assertIn('if self.pairing_type == "sc_passkey":\n                            # No unchecked suffix', body)
        self.assertIn('self.post()', body)

    def test_request_uses_keyboardonly_parameters_from_existing_extension(self):
        body=ast.get_source_segment(self.sul_src, method(self.sul_tree, "Bluetooth_SUL", "get_packet"))
        for expected in ('req.iocap = 0x02', 'req.authentication = 0x2d',
                         'req.initiator_key_distribution = 0x0f',
                         'req.responder_key_distribution = 0x0f',
                         'self.packet_construction.sm.set_preq'):
            self.assertIn(expected, body)

    def test_passkey_prefix_step_uses_keyboardonly_request(self):
        body=ast.get_source_segment(self.sul_src, method(self.sul_tree, "Bluetooth_SUL", "step"))
        self.assertIn('if self.passkey_entry and input_symbol == "pairing_request_pkt":', body)
        self.assertIn('pkt = self.get_packet(input_symbol)', body)

    def test_stage31_does_not_change_original_sc_base_path(self):
        body=ast.get_source_segment(self.fuzz_src, method(self.fuzz_tree, "Fuzz_Session", "__init__"))
        self.assertIn('self.base_sc = ["ll_version_ind_pkt","ll_feature_req_pkt","ll_length_req_pkt","smp_pairing_request_pkt",]',body)

    def test_passkey_state_mutations_not_silently_replayed(self):
        body=ast.get_source_segment(self.fuzz_src, method(self.fuzz_tree, "Fuzz_Session", "fuzz"))
        self.assertNotIn('passkey_state_mutations_pending_stage3_3',body)
        self.assertIn('return self._fuzz_integrated_passkey(campaign)',body)
        self.assertIn('requires a validated integrated manifest',body)

if __name__=='__main__':
    unittest.main()
