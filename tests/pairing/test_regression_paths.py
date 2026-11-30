"""Synthetic regression tests: original pairing paths in SemFuzz.py are unchanged.

SemFuzz.py is read with ``ast`` instead of imported, because importing it pulls in the
Bluetooth SUL (serial port) and LLM client modules.
"""

import ast
import io
import os

SEMFUZZ = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "srcs", "Test_Seq_Generation", "SemFuzz.py")

ORIGINAL_BASE_LEGENCY = [
    "ll_feature_req_pkt", "ll_length_req_pkt", "ll_version_ind_pkt", "smp_pairing_request_pkt",
    "smp_pairing_confirm_pkt", "smp_pairing_random_pkt", "ll_enc_req_pkt", "ll_start_enc_rsp_pkt",
    "smp_encryption_information_pkt", "smp_master_identification_pkt",
    "smp_identity_information_pkt", "smp_identity_address_information_pkt",
    "ll_pause_enc_req_pkt"]
ORIGINAL_BASE_SC = ["ll_version_ind_pkt", "ll_feature_req_pkt", "ll_length_req_pkt",
                    "smp_pairing_request_pkt"]


def _assignments():
    with io.open(SEMFUZZ, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                found.setdefault(t.attr, node.value)
    return found


def _value(node):
    # lists, string literals, + and * only -- evaluated without builtins
    return eval(compile(ast.Expression(node), "SemFuzz.py", "eval"), {"__builtins__": {}})


def test_just_works_paths_unchanged():
    a = _assignments()
    assert _value(a["base_legency"]) == ORIGINAL_BASE_LEGENCY
    assert _value(a["base_sc"]) == ORIGINAL_BASE_SC


def test_sc_passkey_path_has_20_rounds():
    path = _value(_assignments()["base_sc_passkey"])
    assert path.count("smp_pairing_confirm_pkt") == 20
    assert path.count("smp_pairing_random_pkt") == 20
    first = path.index("smp_pairing_confirm_pkt")
    assert path[first:first + 40] == ["smp_pairing_confirm_pkt", "smp_pairing_random_pkt"] * 20
    assert path.index("smp_pairing_public_key_pkt") < first < path.index("smp_pairing_dhkey_check_pkt")
