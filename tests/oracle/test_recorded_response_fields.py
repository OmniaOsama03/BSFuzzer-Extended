"""Real-log-formatted evidence must never imply a complete response window.

The inputs below use the packet-report format in the archived hardware baseline;
these tests are about parsing/evaluation, not ground-truth Bluetooth compliance.
"""
import json

from Oracle.adapters.semfuzz import normalize_semfuzz_line
from Oracle.expr import TRUE, FALSE, UNKNOWN, Context, evaluate_condition
from Oracle.schema import validate_trace


def rec(response="pairing_failed_pkt", report=None, mutation=None):
    if mutation is None:
        mutation = "pairing_request_pkt,SM_Pairing_Request,max_key_size,03"
    if report is None:
        report = "Total response packets number: 1\n\nThe 1 packet name: SM_Failed\n  reason: 10\n"
    return json.dumps({
        "base_path": "(ll_version_ind_pkt),(pairing_request_pkt)",
        "outputs": "(ll_version_ind_pkt),(%s)" % response,
        "mutation": mutation, "fuzz_result": report,
        "time": "2026-11-24 06:58:21", "log": 101,
    })


def normalize(line):
    result = normalize_semfuzz_line(line, "test.jsonl", 1)
    assert validate_trace(result) == []
    assert all(s["observation_complete"] is False for s in result["steps"])
    return result


def eval_field(trace, op, value):
    cond = {"received_field": {"packet": "pairing_failed_pkt", "field": "reason",
                               "op": op, "value": value, "at": "mutated_step"}}
    return evaluate_condition(cond, Context(trace))


def test_realistic_hardware_failure_reason_can_be_checked():
    t = normalize(rec())
    assert t["steps"][1]["received_details"] == [
        {"packet": "pairing_failed_pkt", "fields": {"reason": 10}, "source": "fuzz_result"}]
    value, ev, _ = eval_field(t, "==", "0x0a")
    assert value == TRUE and ev[0]["observed_value"] == 10
    assert eval_field(t, "!=", "0x06")[0] == TRUE
    assert eval_field(t, "==", "0x06")[0] == UNKNOWN  # incomplete window


def test_pairing_response_fields_preserved_without_keys():
    t = normalize(rec(
        response="pairing_response_pkt",
        report="Total response packets number: 1\n\nThe 1 packet name: SM_Pairing_Response\n"
               "  iocap: 3\n  oob: 0\n  authentication: 9\n  max_key_size: 16\n"
               "  initiator_key_distribution: 3\n  responder_key_distribution: 3\n",
    ))
    d = t["steps"][1]["received_details"][0]
    assert d["fields"]["max_key_size"] == 16
    assert d["fields"]["authentication"] == 9


def test_diagnostic_packet_disagreement_never_invents_fields():
    t = normalize(rec(response="security_request_pkt"))
    assert "received_details" not in t["steps"][1]
    assert eval_field(t, "==", 10)[0] == UNKNOWN


def test_unavailable_or_unstructured_report_is_unknown():
    for report in [None, "empty", "Total response packets number: 1\n\nThe 1 packet name: SM_Weird\n  reason: 10"]:
        if report is None:
            line = rec(report="empty")
        else:
            line = rec(report=report)
        t = normalize(line)
        assert "received_details" not in t["steps"][1]
        assert eval_field(t, "==", 10)[0] == UNKNOWN


def test_missing_requested_field_is_unknown_even_with_complete_window():
    t = normalize(rec())
    t["steps"][1]["received_details"][0]["fields"] = {}
    t["steps"][1]["observation_complete"] = True
    c = {"received_field": {"packet": "pairing_failed_pkt", "field": "reason",
                            "op": "==", "value": "0a", "at": "mutated_step"}}
    assert evaluate_condition(c, Context(t))[0] == UNKNOWN


def test_complete_window_can_prove_no_matching_value():
    t = normalize(rec())
    t["steps"][1]["observation_complete"] = True
    assert eval_field(t, "==", "0x06")[0] == FALSE


def test_ambiguous_mutated_step_no_guess():
    line = json.dumps({"base_path": "(pairing_request_pkt),(pairing_request_pkt)",
                       "outputs": "(pairing_failed_pkt),(pairing_failed_pkt)",
                       "mutation": "pairing_request_pkt,SM_Pairing_Request,oob,02",
                       "fuzz_result": "Total response packets number: 1\n\nThe 1 packet name: SM_Failed\n  reason: 10"})
    t = normalize(line)
    assert all("received_details" not in s for s in t["steps"])
    assert eval_field(t, "==", "0a")[0] == UNKNOWN


def test_no_secret_field_propagation():
    t = normalize(rec(report="Total response packets number: 1\n\nThe 1 packet name: SM_Failed\n"
                             "  reason: 10\n  secret: 12345\n  private_key: 222\n"))
    assert t["steps"][1]["received_details"][0]["fields"] == {"reason": 10}


def test_schema_rejects_misaligned_details():
    t = normalize(rec())
    t["steps"][1]["received_details"][0]["packet"] = "security_request_pkt"
    assert any("received_details" in e for e in validate_trace(t))
