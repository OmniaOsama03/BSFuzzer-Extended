"""Human review of rule proposals. ONLY A HUMAN should run `approve` or `reject`.

Run from srcs/:
    python -m RuleProposal.review list
    python -m RuleProposal.review show RULE-SMP-001
    python -m RuleProposal.review approve RULE-SMP-001 --by "Your Name" --reason "..." [--edited FILE]
    python -m RuleProposal.review reject  RULE-SMP-001 --by "Your Name" --reason "..."

approve re-runs every deterministic check, writes rules/approved/<id>.json with status
"approved" and a review-history entry, leaves the proposal in rules/proposed/ unchanged,
and appends the decision to rules/review_log.jsonl.
"""

import argparse
import copy
import datetime
import hashlib
import io
import json
import os
import sys

from Oracle.rules import check_rule
from .clauses import ClauseError, find_clause
from .propose import RULES_DIR, check_proposal


class ReviewError(ValueError):
    pass


def _read_json(path):
    with io.open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _decisions(rules_dir):
    path = os.path.join(rules_dir, "review_log.jsonl")
    if not os.path.exists(path):
        return []
    with io.open(path, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def recheck(rule):
    """Re-fetch the quoted clause and re-run the proposal checks."""
    spec = rule.get("spec") or {}
    try:
        clause = find_clause(spec.get("volume_part"), spec.get("clause"))
    except ClauseError as exc:
        return [str(exc)]
    return check_proposal(rule, [clause])


def list_pending(rules_dir=RULES_DIR):
    decided = {d["rule_id"] for d in _decisions(rules_dir)}
    d = os.path.join(rules_dir, "proposed")
    return sorted(n[:-5] for n in os.listdir(d) if n.endswith(".json") and n[:-5] not in decided)


def show(rule_id, rules_dir=RULES_DIR):
    rule = _read_json(os.path.join(rules_dir, "proposed", rule_id + ".json"))
    return rule, recheck(rule)


def _record(rules_dir, entry):
    with io.open(os.path.join(rules_dir, "review_log.jsonl"), "a", encoding="utf-8",
                 newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def approve(rule_id, by, reason, edited=None, rules_dir=RULES_DIR, today=None):
    if not (by and by.strip()):
        raise ReviewError("--by (the reviewer's name) is required")
    today = today or datetime.date.today().isoformat()
    target = os.path.join(rules_dir, "approved", rule_id + ".json")
    if os.path.exists(target):
        raise ReviewError("%s is already approved" % rule_id)
    proposal_path = os.path.join(rules_dir, "proposed", rule_id + ".json")
    rule = _read_json(edited if edited else proposal_path)
    if rule.get("rule_id") != rule_id:
        raise ReviewError("file's rule_id %r does not match %s" % (rule.get("rule_id"), rule_id))
    problems = recheck(rule)
    if problems:
        raise ReviewError("checks failed, not approved: %s" % "; ".join(problems))

    approved = copy.deepcopy(rule)
    approved["status"] = "approved"
    approved.setdefault("review", {}).setdefault("history", []).append(
        {"decision": "approved", "by": by.strip(), "on": today, "reason": reason or "",
         "edited_by_reviewer": bool(edited)})
    problems = check_rule(approved)              # the oracle's own admission check
    if problems:
        raise ReviewError("oracle would refuse this rule: %s" % "; ".join(problems))
    data = (json.dumps(approved, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with open(target, "wb") as fh:
        fh.write(data)
    entry = {"rule_id": rule_id, "decision": "approved", "by": by.strip(), "on": today,
             "reason": reason or "", "edited_by_reviewer": bool(edited),
             "file_sha256": hashlib.sha256(data).hexdigest()}
    _record(rules_dir, entry)
    return entry


def reject(rule_id, by, reason, rules_dir=RULES_DIR, today=None):
    if not (by and by.strip()):
        raise ReviewError("--by (the reviewer's name) is required")
    if os.path.exists(os.path.join(rules_dir, "approved", rule_id + ".json")):
        raise ReviewError("%s is already approved; remove it from approved/ deliberately first"
                          % rule_id)
    if not os.path.exists(os.path.join(rules_dir, "proposed", rule_id + ".json")):
        raise ReviewError("no proposal %s" % rule_id)
    entry = {"rule_id": rule_id, "decision": "rejected", "by": by.strip(),
             "on": today or datetime.date.today().isoformat(), "reason": reason or ""}
    _record(rules_dir, entry)
    return entry


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):          # spec text has non-ASCII characters
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Human review of oracle rule proposals")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    s = sub.add_parser("show")
    s.add_argument("rule_id")
    for name in ("approve", "reject"):
        p = sub.add_parser(name)
        p.add_argument("rule_id")
        p.add_argument("--by", required=True)
        p.add_argument("--reason", required=True)
        if name == "approve":
            p.add_argument("--edited", help="approve your corrected copy instead of the proposal")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "list":
            for rid in list_pending():
                print(rid)
        elif args.cmd == "show":
            rule, problems = show(args.rule_id)
            print(json.dumps(rule, indent=2, sort_keys=True))
            print("\nchecks:", "OK" if not problems else "FAILED\n  " + "\n  ".join(problems))
        elif args.cmd == "approve":
            print(json.dumps(approve(args.rule_id, args.by, args.reason, args.edited)))
        else:
            print(json.dumps(reject(args.rule_id, args.by, args.reason)))
    except (ReviewError, IOError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
