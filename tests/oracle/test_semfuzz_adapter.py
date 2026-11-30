"""Recorded-data tests: SemFuzz output lines -> normalized traces.

Fixture lines are verbatim copies of result/log_file/Esp32/semfuzz_output.json
(original lines 3, 170, 762, 953) -- see fixtures/README.md.
"""

import io
import json
import os

import pytest

from Oracle.adapters import TraceError, normalize_semfuzz_line
from Oracle.schema import validate_trace


@pytest.fixture
def sample_lines(fixtures_dir):
    with io.open(os.path.join(fixtures_dir, "semfuzz_sample.jsonl"), encoding="utf-8") as fh:
        return [l for l in fh.read().split("\n") if l.strip()]


def test_all_recorded_lines_normalize_to_valid_traces(sample_lines):
    for i, line in enumerate(sample_lines, 1):
        trace = normalize_semfuzz_line(line, "semfuzz_sample.jsonl", i)
        assert validate_trace(trace) == []
        assert all(s["observation_complete"] is False for s in trace["steps"])


def test_field_mutation_with_multi_packet_steps_and_empty(sample_lines):
    t = normalize_semfuzz_line(sample_lines[0], "f", 1)
    assert t["mutation"]["kind"] == "field"
    assert t["mutation"]["packet"] == "ll_pause_enc_req_pkt"
    assert t["mutation"]["step"] == 9
    assert t["steps"][4]["received"] == ["pairing_confirm_pkt", "pairing_public_key_pkt"]
    assert t["steps"][-1]["received"] == []          # recorded as "(empty)"


def test_smp_mutation_answered_by_pairing_failed(sample_lines):
    t = normalize_semfuzz_line(sample_lines[1], "f", 2)
    assert t["mutation"]["packet"] == "pairing_dhkey_check_pkt"
    ms = t["mutation"]["step"]
    assert t["steps"][ms]["received"] == ["pairing_failed_pkt"]


def test_truncation_mutation(sample_lines):
    t = normalize_semfuzz_line(sample_lines[2], "f", 3)
    assert t["mutation"]["kind"] == "truncation"
    assert t["mutation"]["length"] == 7
    assert t["mutation"]["step"] is not None


def test_state_level_record_has_no_mutation(sample_lines):
    t = normalize_semfuzz_line(sample_lines[3], "f", 4)
    assert t["mutation"] is None


def _rec(**kw):
    base = {"base_path": "(a_pkt),(b_pkt)", "outputs": "(x_pkt),(empty)",
            "mutation": "b_pkt,L,f,01", "fuzz_result": None, "time": None, "log": 0}
    base.update(kw)
    return json.dumps(base)


@pytest.mark.parametrize("line,msg", [
    ("", "empty line"),
    ("{not json", "invalid JSON"),
    ("null", "not a JSON object"),
    (_rec(outputs="(x_pkt)"), "steps"),
    (_rec(base_path="a_pkt,b_pkt"), "groups"),
    (_rec(base_path="(a_pkt,c_pkt),(b_pkt)"), "exactly one packet"),
    (_rec(outputs="(x_pkt),(empty,y_pkt)"), "mixes 'empty'"),
    (_rec(mutation="b_pkt,L,f"), "unrecognized mutation"),
    (_rec(mutation="b_pkt,L,f,zz"), "not hex"),
    (_rec(mutation="c_pkt,L,f,01"), "not in base_path"),
])
def test_malformed_input_raises_trace_error(line, msg):
    with pytest.raises(TraceError) as exc:
        normalize_semfuzz_line(line, "f", 1)
    assert msg in str(exc.value)


def test_ambiguous_mutation_step_is_recorded():
    t = normalize_semfuzz_line(_rec(base_path="(b_pkt),(b_pkt)"), "f", 1)
    assert t["mutation"]["step"] is None
    assert t["mutation"]["step_candidates"] == [0, 1]


def test_mutation_step_resolves_repeated_packets():
    # e.g. 20 pairing_confirm_pkt steps in the sc_passkey path
    line = _rec(base_path="(b_pkt),(b_pkt)", outputs="(x_pkt),(y_pkt)",
                mutation_step=1, pairing_type="sc_passkey")
    t = normalize_semfuzz_line(line, "f", 1)
    assert t["mutation"]["step"] == 1
    assert t["metadata"]["pairing_type"] == "sc_passkey"


@pytest.mark.parametrize("step", [0, 5, True])
def test_mutation_step_must_point_at_mutated_packet(step):
    with pytest.raises(TraceError) as exc:
        normalize_semfuzz_line(_rec(mutation_step=step), "f", 1)
    assert "mutation_step" in str(exc.value)
