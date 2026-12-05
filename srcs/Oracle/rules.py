"""Load approved rules for the deterministic oracle.

Only rules that (a) validate against rule format v0.1, (b) have status "approved", and
(c) whose most recent review decision is a recorded human "approved" entry are admitted.
Everything else is rejected *with a reason* -- never silently skipped -- so a reviewer can
see exactly why a rule did not take part in evaluation.
"""

import hashlib
import json
import os

from .schema import validate_rule


class LoadResult(object):
    def __init__(self, admitted, rejected, ruleset):
        self.admitted = admitted      # list of rule dicts, sorted by rule_id
        self.rejected = rejected      # list of {"file": name, "reasons": [...]}, sorted by file
        self.ruleset = ruleset        # {"files": [...], "sha256": hex}

    def __repr__(self):
        return "LoadResult(admitted=%d, rejected=%d)" % (len(self.admitted), len(self.rejected))


def approval_problems(rule):
    """Return reasons why a (schema-valid) rule may not be used by the oracle."""
    problems = []
    if rule.get("status") != "approved":
        problems.append("status is %r, not 'approved'" % rule.get("status"))
    history = rule.get("review", {}).get("history", [])
    if not history:
        problems.append("no recorded review decision")
    else:
        last = history[-1]
        if last.get("decision") != "approved":
            problems.append("latest review decision is %r, not 'approved'" % last.get("decision"))
    return problems


def check_rule(rule):
    """Schema errors plus approval problems for one rule document."""
    errors = validate_rule(rule)
    if errors:
        return errors
    return approval_problems(rule)


def load_rules(directory):
    """Load every *.json file in ``directory`` (non-recursive), in sorted order."""
    admitted, rejected, used = [], [], []
    seen_ids = {}
    if not os.path.isdir(directory):
        raise FileNotFoundError("rules directory not found: %s" % directory)
    names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
    digest = hashlib.sha256()
    for name in names:
        path = os.path.join(directory, name)
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            rule = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            rejected.append({"file": name, "reasons": ["invalid JSON: %s" % exc]})
            continue
        reasons = check_rule(rule)
        if not reasons and rule["rule_id"] in seen_ids:
            reasons = ["duplicate rule_id %s (already loaded from %s)"
                       % (rule["rule_id"], seen_ids[rule["rule_id"]])]
        if reasons:
            rejected.append({"file": name, "reasons": reasons})
            continue
        seen_ids[rule["rule_id"]] = name
        admitted.append(rule)
        used.append(name)
        digest.update(name.encode("utf-8") + b"\0" + raw.replace(b"\r\n", b"\n") + b"\0")
    admitted.sort(key=lambda r: r["rule_id"])
    return LoadResult(admitted, rejected, {"files": used, "sha256": digest.hexdigest()})
