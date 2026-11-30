"""Synthetic tests: rule/trace format validation."""

from Oracle.schema import validate_condition, validate_rule, validate_trace


def test_valid_rule_has_no_errors(make_rule):
    assert validate_rule(make_rule()) == []


def test_rule_missing_spec_text_is_rejected(make_rule):
    rule = make_rule()
    del rule["spec"]["text"]
    assert any("spec.text" in e for e in validate_rule(rule))


def test_bad_rule_id_is_rejected(make_rule):
    assert any("rule_id" in e for e in validate_rule(make_rule(rule_id="rule1")))


def test_unknown_status_is_rejected(make_rule):
    assert any("status" in e for e in validate_rule(make_rule(status="proposed")))


def test_prose_condition_is_rejected(make_rule):
    rule = make_rule()
    rule["verdict_conditions"]["fail"] = "device responds incorrectly"
    assert validate_rule(rule)


def test_unknown_condition_kind_is_rejected():
    assert validate_condition({"maybe": {"packet": "x"}})


def test_unknown_key_in_condition_is_rejected():
    errs = validate_condition({"received": {"packet": "x", "when": 3}})
    assert any("unknown keys" in e for e in errs)


def test_non_hex_value_is_rejected():
    assert validate_condition({"mutation": {"field": "f", "op": "<", "value": "zz"}})


def test_op_without_value_is_rejected():
    assert validate_condition({"mutation": {"field": "f", "op": "<"}})


def test_in_requires_list():
    assert validate_condition({"mutation": {"field": "f", "op": "in", "value": "07"}})
    assert validate_condition({"mutation": {"field": "f", "op": "in", "value": ["07", 8]}}) == []


def test_missing_pass_condition_is_rejected(make_rule):
    rule = make_rule()
    del rule["verdict_conditions"]["pass"]
    assert any("verdict_conditions.pass" in e for e in validate_rule(rule))


def test_valid_trace_has_no_errors(make_trace):
    assert validate_trace(make_trace()) == []


def test_trace_with_wrong_step_index_is_rejected(make_trace):
    t = make_trace([["a"], ["b"]])
    t["steps"][1]["index"] = 5
    assert any("steps[1].index" in e for e in validate_trace(t))


def test_trace_mutation_step_out_of_range_is_rejected(make_trace):
    t = make_trace([["a"]], mutation={"kind": "field", "packet": "pairing_request_pkt",
                                      "value": "00", "step": 4})
    assert any("mutation.step" in e for e in validate_trace(t))
