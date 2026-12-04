"""Milestone 2 tests: clause lookup, old-rule loading, proposal checks, human review.

All LLM calls are FAKE (no network, no API key). Clause lookup reads the real extracted
spec text in data/V5.0 (recorded data). Review tests use temporary directories. The real collection may have been
explicitly approved by the researcher.
"""

import copy
import io
import json
import os

import pytest

from Oracle import evaluate, load_rules
from RuleProposal import propose as P
from RuleProposal import review as R
from RuleProposal.clauses import ClauseError, find_clause, normalize, parse_references
from RuleProposal.llm import LLMError, openai_chat
from RuleProposal.old_rules import load_old_rules

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
REF = "Vol 3 Part H §2.3.4"
QUOTE = ("Both the initiating and responding devices shall check that the resultant "
         "encryption key size is not smaller than the minimum key size parameter for that "
         "device and if it is, the device shall send the Pairing Failed command with error "
         "code \"Encryption Key Size\".")


# ---- clauses -------------------------------------------------------------------------
def test_smp_2_3_4_body_clause_with_page():
    c = find_clause("Vol 3, Part H", "2.3.4")
    assert c["start"] == 1029 and c["page"] == 2311 and c["title"] == "Encryption Key Size"
    assert c["source"].startswith("data/V5.0/SMP.txt:L1029-")
    assert normalize(QUOTE) in normalize(c["text"])


def test_body_heading_not_table_of_contents():
    c = find_clause("Vol 3, Part H", "3.5.5")
    assert c["start"] == 2830 and c["title"] == "Pairing Failed"


def test_link_layer_clause_resolved_in_part_b():
    c = find_clause("Vol 6, Part B", "2.4.2")
    assert c["start"] == 2983 and c["file"] == "LL.txt"


def test_short_sections_and_titles_ending_in_a_digit():
    assert find_clause("Vol 6, Part B", "2.4.2.12")["title"] == "LL_PAUSE_ENC_RSP"
    assert find_clause("Vol 6, Part B", "4.5.8.2")["title"] == "Channel Selection Algorithm #1"


def test_header_block_lines_removed_from_text():
    c = find_clause("Vol 3, Part H", "3.5.5")        # spans page breaks
    assert "Bluetooth SIG Proprietary" not in c["text"]
    assert "BLUETOOTH SPECIFICATION" not in c["text"]


def test_missing_clause_is_an_error():
    with pytest.raises(ClauseError):
        find_clause("Vol 3, Part H", "9.9.9")
    with pytest.raises(ClauseError):
        find_clause("Vol 9, Part Z", "1.1")


@pytest.mark.parametrize("text,expected", [
    ("Vol 3 Part H §3.5.5", [("Vol 3, Part H", "3.5.5")]),
    ("Vol 6 Part B §2.2.5 and §4.5.8.2", [("Vol 6, Part B", "2.2.5"), ("Vol 6, Part B", "4.5.8.2")]),
    ("Vol 3 Part H �3.5.2", [("Vol 3, Part H", "3.5.2")]),
])
def test_parse_references(text, expected):
    assert parse_references(text) == expected


def test_all_real_old_rule_references_resolve():
    old = load_old_rules(P.OLD_RULES)
    assert len(old) == 112
    for r in old:
        for vp, c in parse_references(r["spec_reference"]):
            find_clause(vp, c)


# ---- old rules ------------------------------------------------------------------------
def test_old_rules_fixture():
    old = load_old_rules(os.path.join(FIXTURES, "old_rules_sample.json"))
    assert [(o["layer"], o["field"]) for o in old] == [
        ("BTLE_ADV", "RxAdd"), ("SM_Pairing_Request", "max_key_size"),
        ("LL_CONNECTION_UPDATE_IND", "instant")]
    assert old[1]["spec_reference"].startswith("Vol 3 Part H")


def test_malformed_old_rules_file(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"info_str": "x"} {broken', encoding="utf-8")
    with pytest.raises(ValueError):
        load_old_rules(str(p))


# ---- proposal ---------------------------------------------------------------------------
@pytest.fixture
def rules_dir(tmp_path):
    for sub in ("proposed", "approved"):
        (tmp_path / sub).mkdir()
    return str(tmp_path)


def good_draft(**spec_overrides):
    c = find_clause("Vol 3, Part H", "2.3.4")
    spec = {"version": "5.0", "volume_part": c["volume_part"], "clause": c["clause"],
            "page": c["page"], "text": QUOTE, "source": c["source"]}
    spec.update(spec_overrides)
    return {
        "rule_format": "0.1", "rule_id": "RULE-X-999", "requirement_id": "REQ-SMP-2.3.4",
        "title": "Reject a maximum encryption key size below 7",
        "description": "LLM draft (fake)",
        "spec": spec,
        "preconditions": [{"mutation": {"layer": "SM_Pairing_Request", "field": "max_key_size",
                                        "op": "<", "value": "07"}}],
        "required_events": [],
        "verdict_conditions": {
            "pass": {"received": {"packet": "pairing_failed_pkt", "at": "mutated_step"}},
            "fail": {"received": {"packet": "pairing_response_pkt", "at": "mutated_step"}}},
        "observation_requirements": [],
        "status": "approved",                       # the LLM must not be able to do this
        "provenance": {"generated_by": "llm"},
        "review": {"history": [{"decision": "approved", "by": "llm", "on": "x"}]},
    }


def fake_llm(reply, calls=None):
    def _llm(messages, model):
        if calls is not None:
            calls.append((messages, model))
        return reply if isinstance(reply, str) else json.dumps(reply)
    return _llm


def read_log(rules_dir):
    with io.open(os.path.join(rules_dir, "proposal_log.jsonl"), encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def test_valid_draft_saved_as_pending_review_with_code_provenance(rules_dir):
    calls = []
    res = P.propose(REF, llm=fake_llm(good_draft(), calls), model="gpt-4o-mini",
                    rules_dir=rules_dir, today="2026-11-15")
    assert res["outcome"] == "proposed" and res["rule_id"] == "RULE-SMP-001"
    with io.open(os.path.join(rules_dir, "proposed", "RULE-SMP-001.json"), encoding="utf-8") as fh:
        saved = json.load(fh)
    assert saved["status"] == "pending_review"
    assert saved["review"] == {"history": []}
    assert saved["provenance"] == {"clause": REF, "generated_by": "openai:gpt-4o-mini",
                                   "generated_on": "2026-11-15", "pipeline": "phase-A"}
    assert len(calls) == 1                                       # exactly one LLM call
    prompt = calls[0][0][1]["content"]
    assert "Encryption Key Size" in prompt and "minimum key size parameter" in prompt
    assert read_log(rules_dir)[-1]["outcome"] == "proposed"


def test_rule_ids_increment(rules_dir):
    for expected in ("RULE-SMP-001", "RULE-SMP-002"):
        res = P.propose(REF, llm=fake_llm(good_draft()), rules_dir=rules_dir)
        assert res["rule_id"] == expected


@pytest.mark.parametrize("mutate,error", [
    (lambda d: d["spec"].update(text="The device shall always accept any key size."), "verbatim"),
    (lambda d: d["spec"].update(source="data/V5.0/SMP.txt:L1-L5"), "spec.source"),
    (lambda d: d["spec"].update(page=2400), "spec.page"),
    (lambda d: d["spec"].update(clause="2.3.5"), "spec.clause"),
    (lambda d: d["verdict_conditions"]["fail"]["received"].update(packet="made_up_pkt"), "unknown packet"),
    (lambda d: d["preconditions"][0]["mutation"].update(field="max_key_len"), "unknown field"),
    (lambda d: d["preconditions"][0]["mutation"].update(layer="SM_Made_Up"), "unknown layer"),
    (lambda d: d.update(verdict_conditions={"pass": "device rejects", "fail": "device accepts"}), "verdict_conditions"),
])
def test_bad_drafts_rejected_and_logged_not_saved(rules_dir, mutate, error):
    draft = good_draft()
    mutate(draft)
    res = P.propose(REF, llm=fake_llm(draft), rules_dir=rules_dir)
    assert res["outcome"] == "rejected"
    assert any(error in e for e in res["errors"]), res["errors"]
    assert os.listdir(os.path.join(rules_dir, "proposed")) == []
    assert read_log(rules_dir)[-1]["outcome"] == "rejected"


def test_non_json_reply_rejected(rules_dir):
    res = P.propose(REF, llm=fake_llm("Sure! Here is your rule: ..."), rules_dir=rules_dir)
    assert res["outcome"] == "rejected" and "not JSON" in res["errors"][0]


def test_no_rule_reply_is_logged(rules_dir):
    res = P.propose(REF, llm=fake_llm({"no_rule": "clause is descriptive only"}), rules_dir=rules_dir)
    assert res["outcome"] == "no_rule" and os.listdir(os.path.join(rules_dir, "proposed")) == []


def test_unresolvable_reference_makes_no_llm_call(rules_dir):
    calls = []
    res = P.propose("Vol 3 Part H §9.9.9", llm=fake_llm(good_draft(), calls), rules_dir=rules_dir)
    assert res["outcome"] == "error" and calls == []


def test_dry_run_makes_no_call_and_writes_nothing(rules_dir):
    calls = []
    old = load_old_rules(os.path.join(FIXTURES, "old_rules_sample.json"))[1]
    res = P.propose(old["spec_reference"], old, llm=fake_llm(good_draft(), calls),
                    rules_dir=rules_dir, dry_run=True)
    assert res["outcome"] == "dry_run" and calls == []
    assert not os.path.exists(os.path.join(rules_dir, "proposal_log.jsonl"))
    user = res["messages"][1]["content"]
    assert "unverified hint" in user and "max_key_size" in user and "CLAUSE TEXT" in user


def test_missing_api_key_gives_clear_error(monkeypatch, tmp_path):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("BSFUZZ_KEY_FILE", str(tmp_path / "absent.json"))
    with pytest.raises(LLMError) as exc:
        openai_chat([{"role": "user", "content": "x"}], "gpt-4o-mini")
    assert "OPENAI_API_KEY" in str(exc.value) and "gpt_api_key" in str(exc.value)


def test_api_key_read_from_key_file(monkeypatch, tmp_path):
    from RuleProposal.llm import api_key
    path = tmp_path / "model_key.json"
    path.write_text(json.dumps({"llm_key": {"gpt_api_key": "sk-from-file"}}), encoding="utf-8")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("BSFUZZ_KEY_FILE", str(path))
    assert api_key() == "sk-from-file"
    monkeypatch.setenv("OPENAI_API_KEY", "sk-from-env")        # environment wins
    assert api_key() == "sk-from-env"


def test_key_file_without_gpt_key_is_a_clear_error(monkeypatch, tmp_path):
    from RuleProposal.llm import api_key
    path = tmp_path / "model_key.json"
    path.write_text(json.dumps({"llm_key": {"grok_api_key": "x"}}), encoding="utf-8")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("BSFUZZ_KEY_FILE", str(path))
    with pytest.raises(LLMError) as exc:
        api_key()
    assert "gpt_api_key" in str(exc.value)


def test_llm_error_is_logged(rules_dir):
    def broken(messages, model):
        raise LLMError("network down")
    res = P.propose(REF, llm=broken, rules_dir=rules_dir)
    assert res["outcome"] == "error" and "network down" in res["errors"][0]


# ---- review ----------------------------------------------------------------------------
@pytest.fixture
def proposed(rules_dir):
    res = P.propose(REF, llm=fake_llm(good_draft()), rules_dir=rules_dir)
    return res["rule_id"]


def _read(path):
    with io.open(path, encoding="utf-8") as fh:
        return fh.read()


def test_approve_copies_logs_and_keeps_proposal(rules_dir, proposed):
    original = _read(os.path.join(rules_dir, "proposed", proposed + ".json"))
    assert R.list_pending(rules_dir) == [proposed]
    entry = R.approve(proposed, "Test Reviewer", "matches 2.3.4", rules_dir=rules_dir, today="2026-11-15")
    approved = json.loads(_read(os.path.join(rules_dir, "approved", proposed + ".json")))
    assert approved["status"] == "approved"
    assert approved["review"]["history"][-1]["by"] == "Test Reviewer"
    assert _read(os.path.join(rules_dir, "proposed", proposed + ".json")) == original
    log = [json.loads(l) for l in _read(os.path.join(rules_dir, "review_log.jsonl")).splitlines()]
    assert log[-1]["decision"] == "approved" and log[-1]["file_sha256"] == entry["file_sha256"]
    assert R.list_pending(rules_dir) == []


def test_approve_requires_reviewer_and_refuses_twice(rules_dir, proposed):
    with pytest.raises(R.ReviewError):
        R.approve(proposed, "  ", "x", rules_dir=rules_dir)
    R.approve(proposed, "Test Reviewer", "ok", rules_dir=rules_dir)
    with pytest.raises(R.ReviewError):
        R.approve(proposed, "Test Reviewer", "again", rules_dir=rules_dir)


def test_approve_refuses_when_checks_fail(rules_dir, proposed):
    path = os.path.join(rules_dir, "proposed", proposed + ".json")
    rule = json.loads(_read(path))
    rule["spec"]["text"] = "invented requirement"
    edited = os.path.join(rules_dir, "edited.json")
    with io.open(edited, "w", encoding="utf-8") as fh:
        json.dump(rule, fh)
    with pytest.raises(R.ReviewError) as exc:
        R.approve(proposed, "Test Reviewer", "x", edited=edited, rules_dir=rules_dir)
    assert "verbatim" in str(exc.value)
    assert not os.path.exists(os.path.join(rules_dir, "approved", proposed + ".json"))


def test_approve_edited_copy_keeps_original(rules_dir, proposed):
    path = os.path.join(rules_dir, "proposed", proposed + ".json")
    original = _read(path)
    rule = json.loads(original)
    rule["title"] = "Corrected by reviewer"
    edited = os.path.join(rules_dir, "edited.json")
    with io.open(edited, "w", encoding="utf-8") as fh:
        json.dump(rule, fh)
    entry = R.approve(proposed, "Test Reviewer", "fixed title", edited=edited, rules_dir=rules_dir)
    assert entry["edited_by_reviewer"] is True
    approved = json.loads(_read(os.path.join(rules_dir, "approved", proposed + ".json")))
    assert approved["title"] == "Corrected by reviewer"
    assert _read(path) == original


def test_reject_logs_and_copies_nothing(rules_dir, proposed):
    R.reject(proposed, "Test Reviewer", "wrong clause", rules_dir=rules_dir)
    assert os.listdir(os.path.join(rules_dir, "approved")) == []
    assert R.list_pending(rules_dir) == []
    with pytest.raises(R.ReviewError):
        R.reject("RULE-SMP-404", "Test Reviewer", "x", rules_dir=rules_dir)


# ---- end to end --------------------------------------------------------------------------
def test_proposal_to_oracle_verdict(rules_dir, proposed):
    approved_dir = os.path.join(rules_dir, "approved")
    assert load_rules(approved_dir).admitted == []              # pending rules are not used
    R.approve(proposed, "Test Reviewer", "ok", rules_dir=rules_dir)
    loaded = load_rules(approved_dir)
    assert [r["rule_id"] for r in loaded.admitted] == [proposed]

    def trace(received):
        return {"trace_format": "0.1", "source": {"file": "synthetic", "line": 1},
                "metadata": {}, "steps": [{"index": 0, "sent": "pairing_request_pkt",
                                            "received": received, "observation_complete": False}],
                "mutation": {"kind": "field", "packet": "pairing_request_pkt",
                             "layer": "SM_Pairing_Request", "field": "max_key_size",
                             "value": "06", "step": 0}}
    assert evaluate(trace(["pairing_failed_pkt"]), loaded.admitted)["verdict"] == "PASS"
    assert evaluate(trace(["pairing_response_pkt"]), loaded.admitted)["verdict"] == "FAIL"
    assert evaluate(trace([]), loaded.admitted)["verdict"] == "INCONCLUSIVE"


def test_real_rules_directory_untouched():
    real = os.path.join(P.RULES_DIR, "approved")
    from pathlib import Path
    from Oracle.adapters.campaign_validation import contract_digest
    names = {p.name for p in Path(real).glob('*.json')}
    manifest = Path(P.RULES_DIR) / 'reviewed/approval_manifest.json'
    if not manifest.exists():
        assert not names
        return
    frozen=json.loads(manifest.read_text())
    drafts=Path(P.RULES_DIR)/'reviewed/proposed'
    assert names == {p.name for p in drafts.glob('*.json')}
    loaded=load_rules(real)
    assert len(loaded.admitted)==frozen['approved_count']==100 and not loaded.rejected
    assert loaded.ruleset['sha256']==frozen['ruleset_sha256']
    for rule in loaded.admitted:
        assert contract_digest(rule)==contract_digest(json.loads((drafts/(rule['rule_id']+'.json')).read_text()))
