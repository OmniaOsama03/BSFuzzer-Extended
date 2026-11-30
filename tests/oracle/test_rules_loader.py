"""Synthetic tests: only valid, human-approved rules are admitted."""

import json

from Oracle.rules import load_rules


def write(dirpath, name, obj):
    p = dirpath / name
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
    return p


def test_approved_rule_is_admitted(tmp_path, make_rule):
    write(tmp_path, "r1.json", make_rule())
    res = load_rules(str(tmp_path))
    assert [r["rule_id"] for r in res.admitted] == ["RULE-TEST-001"]
    assert res.rejected == []
    assert res.ruleset["files"] == ["r1.json"] and len(res.ruleset["sha256"]) == 64


def test_pending_review_rule_is_rejected(tmp_path, make_rule):
    write(tmp_path, "r1.json", make_rule(status="pending_review"))
    res = load_rules(str(tmp_path))
    assert res.admitted == []
    assert "not 'approved'" in res.rejected[0]["reasons"][0]


def test_approved_status_without_review_is_rejected(tmp_path, make_rule):
    write(tmp_path, "r1.json", make_rule(review={"history": []}))
    res = load_rules(str(tmp_path))
    assert res.admitted == [] and "no recorded review decision" in res.rejected[0]["reasons"]


def test_latest_decision_must_be_approval(tmp_path, make_rule):
    rule = make_rule()
    rule["review"]["history"].append({"decision": "rejected", "by": "reviewer",
                                      "on": "2026-11-14", "reason": "wrong clause"})
    write(tmp_path, "r1.json", rule)
    assert load_rules(str(tmp_path)).admitted == []


def test_invalid_json_and_schema_errors_are_reported(tmp_path, make_rule):
    write(tmp_path, "a.json", "{not json")
    bad = make_rule(rule_id="RULE-TEST-002")
    bad["verdict_conditions"]["fail"] = "prose only"
    write(tmp_path, "b.json", bad)
    res = load_rules(str(tmp_path))
    assert res.admitted == []
    assert [r["file"] for r in res.rejected] == ["a.json", "b.json"]


def test_duplicate_rule_id_is_rejected(tmp_path, make_rule):
    write(tmp_path, "a.json", make_rule())
    write(tmp_path, "b.json", make_rule())
    res = load_rules(str(tmp_path))
    assert len(res.admitted) == 1 and "duplicate" in res.rejected[0]["reasons"][0]


def test_non_json_files_are_ignored(tmp_path, make_rule):
    write(tmp_path, "notes.txt", "hello")
    write(tmp_path, "r.json", make_rule())
    assert len(load_rules(str(tmp_path)).admitted) == 1


def test_ruleset_hash_changes_with_content(tmp_path, make_rule):
    write(tmp_path, "r.json", make_rule())
    h1 = load_rules(str(tmp_path)).ruleset["sha256"]
    write(tmp_path, "r.json", make_rule(title="Changed title"))
    assert load_rules(str(tmp_path)).ruleset["sha256"] != h1


def test_real_approved_directory_loads(fixtures_dir):
    import os
    approved = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(fixtures_dir))),
                            "rules", "approved")
    res = load_rules(approved)
    assert res.rejected == []
