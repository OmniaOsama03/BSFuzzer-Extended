"""Regression tests for SemFuzz state-sequence mutation records."""
import json
import pytest
from Oracle.adapters.semfuzz import TraceError, normalize_semfuzz_line
from Oracle.evaluator import evaluate
from Oracle.schema import validate_trace, validate_condition


def record(base_path, mutation, outputs=None, **extras):
    groups = base_path.count("(")
    return json.dumps({"base_path": base_path,
                       "outputs": outputs or ",".join("(empty)" for _ in range(groups)),
                       "mutation": mutation, **extras})


def test_state_mutation_single_occurrence_does_not_claim_single_step():
    t = normalize_semfuzz_line(record("(ll_version_ind_pkt),(ll_connection_update_ind_pkt)",
                                      "ll_connection_update_ind_pkt"), "sample", 1)
    assert validate_trace(t) == []
    assert t["mutation"] == {"kind": "state", "packet": "ll_connection_update_ind_pkt",
                             "raw": "ll_connection_update_ind_pkt", "step_candidates": [1],
                             "step": None}
    r = evaluate(t, [], "recorded")
    assert r["verdict"] == "INCONCLUSIVE"
    assert r["errors"] == []


def test_state_mutation_repeated_packet_preserves_ambiguity():
    t = normalize_semfuzz_line(record("(ll_version_ind_pkt),(ll_connection_update_ind_pkt),(ll_connection_update_ind_pkt)",
                                      "ll_connection_update_ind_pkt"), "sample", 2)
    assert validate_trace(t) == []
    assert t["mutation"]["step_candidates"] == [1, 2]
    assert t["mutation"]["step"] is None


def test_state_mutation_packet_may_be_absent_if_sequence_was_changed():
    t = normalize_semfuzz_line(record("(ll_version_ind_pkt),(ll_length_req_pkt)",
                                      "ll_connection_update_ind_pkt"), "sample", 3)
    assert validate_trace(t) == []
    assert t["mutation"]["step_candidates"] == []
    assert t["mutation"]["step"] is None


def test_known_mutation_syntaxes_are_not_reinterpreted():
    for mutation, kind in [("ll_length_req_pkt,LL_LENGTH_REQ,max_rx_bytes,07", "field"),
                           ("ll_length_req_pkt truncated to 7 bytes", "truncation")]:
        t = normalize_semfuzz_line(record("(ll_length_req_pkt)", mutation), "sample", 4)
        assert validate_trace(t) == []
        assert t["mutation"]["kind"] == kind


def test_state_kind_is_valid_in_rule_condition_schema():
    assert validate_condition({"mutation": {"kind": "state", "packet": "ll_connection_update_ind_pkt"}}) == []


def test_bad_mutation_is_still_rejected():
    with pytest.raises(TraceError, match="unrecognized mutation format"):
        normalize_semfuzz_line(record("(ll_length_req_pkt)", "garbage"), "sample", 5)


def test_explicit_mutation_step_must_be_a_real_candidate():
    t = normalize_semfuzz_line(record("(ll_connection_update_ind_pkt)",
                        "ll_connection_update_ind_pkt", mutation_step=0), "sample", 6)
    assert t["mutation"]["step"] == 0
    with pytest.raises(TraceError, match="mutation_step"):
        normalize_semfuzz_line(record("(ll_connection_update_ind_pkt)",
                           "ll_connection_update_ind_pkt", mutation_step=2), "sample", 7)
