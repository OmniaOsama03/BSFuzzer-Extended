"""Synthetic/recorded tests: determinism and import isolation."""

import copy
import io
import json
import os
import subprocess
import sys

from Oracle import evaluate, normalize_semfuzz_line


def _serialize(report):
    return json.dumps(report, sort_keys=True)


# ORC-14 identical inputs -> byte-identical reports, independent of rule input order
def test_orc14_repeated_evaluation_is_identical(make_rule, make_trace):
    rules = [make_rule(rule_id="RULE-TEST-00%d" % i) for i in (3, 1, 2)]
    trace = make_trace([["pairing_response_pkt"], ["pairing_failed_pkt"]])
    first = _serialize(evaluate(copy.deepcopy(trace), copy.deepcopy(rules), "synthetic"))
    for _ in range(3):
        assert _serialize(evaluate(copy.deepcopy(trace), copy.deepcopy(rules), "synthetic")) == first
    reordered = list(reversed(copy.deepcopy(rules)))
    assert _serialize(evaluate(copy.deepcopy(trace), reordered, "synthetic")) == first


def test_evaluate_does_not_mutate_inputs(make_rule, make_trace):
    rule, trace = make_rule(), make_trace()
    r0, t0 = copy.deepcopy(rule), copy.deepcopy(trace)
    evaluate(trace, [rule])
    assert rule == r0 and trace == t0


def test_recorded_lines_deterministic(make_rule, fixtures_dir):
    with io.open(os.path.join(fixtures_dir, "semfuzz_sample.jsonl"), encoding="utf-8") as fh:
        lines = [l for l in fh.read().split("\n") if l.strip()]
    run = lambda: [_serialize(evaluate(normalize_semfuzz_line(l, "s", i), [make_rule()],
                                       "recorded")) for i, l in enumerate(lines, 1)]
    assert run() == run()


def test_oracle_import_pulls_in_no_hardware_or_llm_modules():
    srcs = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "srcs")
    code = ("import sys; sys.path.insert(0, %r); import Oracle, Oracle.cli; "
            "bad = sorted(m for m in sys.modules if m.split('.')[0] in "
            "('BSFuzz','scapy','langchain','langchain_openai','langchain_community',"
            "'serial','openai','Crypto','faiss')); print(bad)") % srcs
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         check=True)
    assert out.stdout.strip() == "[]"
