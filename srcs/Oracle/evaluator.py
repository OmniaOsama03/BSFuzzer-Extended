"""Deterministic verdict evaluation: (normalized trace, approved rules) -> report.

Pure function: no I/O, no network, no clock, no randomness, and no LLM. Rules are
processed in sorted rule_id order and every list in the report is sorted, so identical
inputs always serialize to identical bytes (use json.dumps(..., sort_keys=True)).

Per-rule verdict:
  precondition FALSE                       -> not applicable
  precondition UNKNOWN                     -> INCONCLUSIVE
  required event not TRUE                  -> INCONCLUSIVE
  "complete_window" required but missing   -> INCONCLUSIVE
  fail TRUE and pass TRUE                  -> INCONCLUSIVE + error (conflict)
  fail TRUE                                -> FAIL
  pass TRUE                                -> PASS
  otherwise                                -> INCONCLUSIVE
Combined verdict:
  any FAIL -> FAIL; else any INCONCLUSIVE or error -> INCONCLUSIVE;
  else >= 1 applicable rule all PASS -> PASS; no applicable rules -> INCONCLUSIVE.
"""

from .expr import TRUE, FALSE, UNKNOWN, Context, EvalError, evaluate_condition
from .rules import check_rule
from .schema import EVIDENCE_TYPES, RULE_FORMAT, TRACE_FORMAT, validate_trace

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_APPLICABLE = "NOT_APPLICABLE"


def _rule_result(rule, ctx):
    """Evaluate one rule. Returns dict with verdict, evidence, notes, errors."""
    rid = rule["rule_id"]
    res = {"rule_id": rid, "verdict": INCONCLUSIVE, "evidence": [], "notes": [], "errors": []}
    try:
        preconditions = rule["preconditions"]
        if preconditions:
            value, _, notes = evaluate_condition({"all": preconditions}, ctx)
            if value == FALSE:
                res["verdict"] = NOT_APPLICABLE
                res["notes"].append("conjunctive preconditions are FALSE")
                return res
            if value == UNKNOWN:
                res["notes"] += ["conjunctive preconditions are UNKNOWN"] + notes
                return res
        for i, cond in enumerate(rule["required_events"]):
            value, _, notes = evaluate_condition(cond, ctx)
            if value != TRUE:
                res["notes"] += ["required event %d is %s" % (i, value)] + notes
                return res
        if "complete_window" in rule.get("observation_requirements", []):
            ms = (ctx.mutation or {}).get("step")
            relevant = ctx.steps if ms is None else [s for s in ctx.steps if s["index"] >= ms]
            if not relevant or not all(s["observation_complete"] for s in relevant):
                res["notes"].append("rule requires a complete observation window; "
                                    "trace does not establish one")
                return res
        vc = rule["verdict_conditions"]
        f_val, f_ev, f_notes = evaluate_condition(vc["fail"], ctx)
        p_val, p_ev, p_notes = evaluate_condition(vc["pass"], ctx)
        if f_val == TRUE and p_val == TRUE:
            res["errors"].append("conflict: both pass and fail conditions are TRUE")
            res["evidence"] = f_ev + p_ev
            return res
        if f_val == TRUE:
            res["verdict"] = FAIL
            res["evidence"] = f_ev
            return res
        if p_val == TRUE:
            res["verdict"] = PASS
            res["evidence"] = p_ev
            return res
        res["notes"] += f_notes + p_notes
        if "inconclusive" in vc:
            i_val, i_ev, i_notes = evaluate_condition(vc["inconclusive"], ctx)
            if i_val == TRUE:
                res["notes"].append("inconclusive condition is TRUE")
                res["evidence"] = i_ev
                return res
        res["notes"].append("no verdict condition was TRUE")
        return res
    except (EvalError, KeyError, TypeError, IndexError) as exc:
        res["verdict"] = INCONCLUSIVE
        res["errors"].append("evaluation error: %s: %s" % (type(exc).__name__, exc))
        return res


def _test_id(trace):
    src = trace.get("source") if isinstance(trace, dict) else None
    if not isinstance(src, dict):
        return "unknown"
    if src.get("line") is not None:
        return "%s:%s" % (src.get("file"), src.get("line"))
    return str(src.get("file"))


def error_report(test_id, errors, evidence_type, ruleset=None):
    """Report for input that could not be evaluated at all (never PASS)."""
    return _finish({
        "test_id": test_id, "verdict": INCONCLUSIVE, "applicable_rule_ids": [],
        "passed_rule_ids": [], "failed_rule_ids": [], "inconclusive_rule_ids": [],
        "rule_results": [], "evidence": [],
        "explanation": "trace could not be evaluated; see errors",
        "errors": sorted(errors),
    }, evidence_type, ruleset)


def _finish(report, evidence_type, ruleset):
    report["evidence_type"] = evidence_type
    report["ruleset"] = ruleset or {"files": [], "sha256": None}
    report["trace_format"] = TRACE_FORMAT
    report["rule_format"] = RULE_FORMAT
    return report


def evaluate(trace, rules, evidence_type="synthetic", ruleset=None):
    """Evaluate a normalized trace against already-loaded approved rules."""
    if evidence_type not in EVIDENCE_TYPES:
        raise ValueError("evidence_type must be one of %s" % list(EVIDENCE_TYPES))
    trace_errors = validate_trace(trace)
    if trace_errors:
        return error_report(_test_id(trace), ["invalid trace: " + e for e in trace_errors],
                            evidence_type, ruleset)

    # Campaign projections contain partial host observations. Do not silently
    # apply legacy verdict rules to them before the evidence/rule contract is
    # reviewed. Individual predicates remain available for offline diagnostics.
    if trace.get("source", {}).get("kind") == "campaign_probe":
        return error_report(_test_id(trace),
                            ["campaign projection is development-only; rule evidence contract not approved"],
                            evidence_type, ruleset)

    if "scoped_facts" in trace and (evidence_type != "synthetic" or trace.get("source", {}).get("kind") != "synthetic"):
        return error_report(_test_id(trace), ["scoped facts are synthetic-only until independent artifact verification"], evidence_type, ruleset)

    # The new logical-event schema has no real-artifact verifier yet. Do not
    # mistake syntactically valid source references for verified hardware facts.
    if "logical_evidence" in trace and (evidence_type != "synthetic" or
                                       trace.get("source", {}).get("kind") != "synthetic"):
        return error_report(_test_id(trace),
                            ["logical evidence is synthetic-only until independent artifact verification"],
                            evidence_type, ruleset)

    errors = []
    usable = []
    for rule in rules:
        problems = check_rule(rule)   # defence in depth: loader already filters
        if problems:
            errors.append("rule %s refused: %s" % ((rule.get("rule_id") if isinstance(rule, dict) else None), "; ".join(problems)))
        else:
            usable.append(rule)
    usable.sort(key=lambda r: r["rule_id"])

    ctx = Context(trace)
    results = [_rule_result(r, ctx) for r in usable]
    applicable = [r for r in results if r["verdict"] != NOT_APPLICABLE]
    for r in results:
        errors += ["%s: %s" % (r["rule_id"], e) for e in r["errors"]]

    ids = lambda v: sorted(r["rule_id"] for r in applicable if r["verdict"] == v)
    failed, passed, inconclusive = ids(FAIL), ids(PASS), ids(INCONCLUSIVE)

    if failed:
        verdict = FAIL
        explanation = "approved rule(s) violated: %s" % ", ".join(failed)
    elif inconclusive or errors:
        verdict = INCONCLUSIVE
        explanation = ("insufficient evidence for rule(s): %s" % ", ".join(inconclusive)
                       if inconclusive else "evaluation errors occurred")
    elif applicable:
        verdict = PASS
        explanation = "all applicable approved rules satisfied: %s" % ", ".join(passed)
    else:
        verdict = INCONCLUSIVE
        explanation = "no applicable approved rules"

    evidence = [dict(e, rule_id=r["rule_id"]) for r in applicable
                if r["verdict"] in (FAIL, PASS) and (verdict != FAIL or r["verdict"] == FAIL)
                for e in r["evidence"]]
    report = {
        "test_id": _test_id(trace),
        "verdict": verdict,
        "applicable_rule_ids": sorted(r["rule_id"] for r in applicable),
        "passed_rule_ids": passed,
        "failed_rule_ids": failed,
        "inconclusive_rule_ids": inconclusive,
        "rule_results": results,
        "evidence": evidence,
        "explanation": explanation,
        "errors": sorted(errors),
    }
    return _finish(report, evidence_type, ruleset)
