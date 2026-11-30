"""Phase A rule proposal: one clause -> one LLM draft -> deterministic checks -> rules/proposed/.

The LLM only drafts. Code then forces status "pending_review", sets provenance and the
rule ID itself, and rejects any draft whose quote is not verbatim in the fetched clause,
whose source/clause/page differ from what was fetched, or that uses unknown packet or
field names. Every attempt is logged in rules/proposal_log.jsonl.

Run from srcs/:
    python -m RuleProposal.propose --old-rule 0 [--dry-run]
    python -m RuleProposal.propose --old-rules-all --limit 5
    python -m RuleProposal.propose --clause "Vol 3 Part H §2.3.4"
"""

import argparse
import ast
import datetime
import io
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

from Oracle.schema import validate_rule
from .clauses import ClauseError, find_clause, normalize, parse_references
from .llm import LLMError, default_model, openai_chat
from .old_rules import load_old_rules

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES_DIR = os.path.join(REPO, "rules")
OLD_RULES = os.path.join(REPO, "result", "log_file", "Esp32", "answer_result1.json")
# BSFuzzer's field-semantics files. merged.xml (the one config/semfuzz_config.json uses)
# covers only part of the layers, so the union is used; earlier files win on overlap.
FIELD_XMLS = [os.path.join(REPO, "data", "sem_seed", n) for n in
              ("merged.xml", "merged copy.xml", "smp_layer.xml", "link_layer.xml", "smp_layer3.xml")]
SUL_FILE = os.path.join(REPO, "srcs", "Send_Packet", "Bluetooth_SUL.py")
LAYER_TAG = {"Vol 3, Part H": "SMP", "Vol 3, Part A": "L2CAP", "Vol 3, Part F": "ATT"}

INSTRUCTIONS = """You convert ONE Bluetooth Core v5.0 clause into ONE rule proposal for a
deterministic BLE fuzzing oracle. Reply with a single JSON object and nothing else.

Hard requirements:
- Use only the CLAUSE TEXT below. Never invent requirements, clause numbers or pages.
- spec.text must be an exact, consecutive quotation copied from the CLAUSE TEXT.
- spec.version, spec.volume_part, spec.clause, spec.page and spec.source must be copied
  exactly from the CLAUSE header you quote from.
- Only a "shall"/"shall not" requirement may produce a fail condition.
- Packet names in conditions must come from KNOWN PACKETS. Mutation conditions must use
  layer/field names from FIELD INFO.
- Seeing a packet is evidence; NOT seeing one ("empty") is not. Use no_response only when
  the clause itself requires silence.
- The OLD BSFUZZ RULE is an unverified hint. Do not copy its verdict unless the clause
  supports it.
- If the clause does not support a checkable rule, reply {"no_rule": "<reason>"}.

Rule format 0.1 (all keys required unless marked optional):
{"rule_format": "0.1", "rule_id": "RULE-X-000", "requirement_id": "REQ-<LAYER>-<clause>",
 "title": str, "description": str,
 "spec": {"version": "5.0", "volume_part": str, "clause": str, "page": str|int,
          "text": str, "source": str},
 "preconditions": [cond...], "required_events": [cond...],
 "verdict_conditions": {"pass": cond, "fail": cond, "inconclusive": cond (optional)},
 "observation_requirements": [],
 "status": "pending_review", "provenance": {"generated_by": "llm"},
 "review": {"history": []}}
Conditions (exactly one key each):
 {"all": [cond...]}, {"any": [cond...]}, {"not": cond},
 {"mutation": {"kind"?: "field"|"truncation"|"none", "packet"?: str, "layer"?: str,
               "field"?: str, "op"?: "=="|"!="|"<"|"<="|">"|">="|"in", "value"?: hex-str|int}},
 {"received": {"packet": str, "at"?: "mutated_step"|"after_mutated"|"any"|int}},
 {"no_response": {"at"?: ...}},
 {"order": {"sequence": [str, str], "at"?: ...}},
 {"count": {"received": str, "op": str, "value": int, "at"?: ...}}
"""


class ProposalError(ValueError):
    pass


def known_packets():
    """Packet names BSFuzzer can send/receive (Bluetooth_SUL advpkts/llpkts/smppkts)."""
    with io.open(SUL_FILE, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    names = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Attribute)
                and node.targets[0].attr in ("advpkts", "llpkts", "smppkts")):
            names.update(ast.literal_eval(node.value)[1:])
    return names


def field_info():
    """{layer: {field: {bits, semantic, defined_values}}} from BSFuzzer's field XML files."""
    info = {}
    for path in FIELD_XMLS:
        if not os.path.exists(path):
            continue
        for pkt in ET.parse(path).getroot().iter("packet"):
            fields = info.setdefault(pkt.get("name"), {})
            for f in pkt.findall("field"):
                fields.setdefault(f.get("name"), {k: (f.findtext(t) or "").strip() for k, t in
                                                  (("bits", "field_bit_length"),
                                                   ("semantic", "semantic"),
                                                   ("defined_values", "defined_values"))})
    return info


def _conditions(rule):
    stack = list(rule.get("preconditions", [])) + list(rule.get("required_events", []))
    stack += list((rule.get("verdict_conditions") or {}).values())
    while stack:
        c = stack.pop()
        if not isinstance(c, dict) or len(c) != 1:
            continue
        kind, body = next(iter(c.items()))
        if kind in ("all", "any"):
            stack.extend(body if isinstance(body, list) else [])
        elif kind == "not":
            stack.append(body)
        else:
            yield kind, body


def check_proposal(rule, clauses, packets=None, fields=None):
    """Deterministic checks of a draft against the fetched clause(s). Returns errors."""
    errors = validate_rule(rule)
    spec = rule.get("spec") if isinstance(rule, dict) else None
    if not isinstance(spec, dict):
        return errors or ["spec missing"]
    match = [c for c in clauses if c["source"] == spec.get("source")]
    if not match:
        errors.append("spec.source %r is not one of the fetched clauses %s"
                      % (spec.get("source"), [c["source"] for c in clauses]))
    else:
        c = match[0]
        for key in ("volume_part", "clause"):
            if spec.get(key) != c[key]:
                errors.append("spec.%s %r != fetched %r" % (key, spec.get(key), c[key]))
        if str(spec.get("page")) != str(c["page"]):
            errors.append("spec.page %r != fetched %r" % (spec.get("page"), c["page"]))
        quote = normalize(spec.get("text"))
        if not quote or quote not in normalize(c["text"]):
            errors.append("spec.text is not a verbatim quotation from %s" % c["source"])
    if spec.get("version") != "5.0":
        errors.append("spec.version must be '5.0'")
    packets = known_packets() if packets is None else packets
    fields = field_info() if fields is None else fields
    for kind, body in _conditions(rule):
        if not isinstance(body, dict):
            continue
        names = []
        if kind == "received":
            names = [body.get("packet")]
        elif kind == "order":
            names = list(body.get("sequence") or [])
        elif kind == "count":
            names = [body.get("received")]
        elif kind == "mutation" and "packet" in body:
            names = [body.get("packet")]
        for n in names:
            if isinstance(n, str) and n.replace("smp_", "", 1) not in packets:
                errors.append("unknown packet name %r" % n)
        if kind == "mutation":
            layer, field = body.get("layer"), body.get("field")
            if layer is not None and layer not in fields:
                errors.append("unknown layer %r (not in field XMLs)" % layer)
            elif field is not None and layer is not None and field not in fields[layer]:
                errors.append("unknown field %r in layer %r" % (field, layer))
            elif field is not None and layer is None and not any(field in f for f in fields.values()):
                errors.append("unknown field %r" % field)
    return sorted(set(errors))


def next_rule_id(tag, rules_dir):
    used = []
    for sub in ("proposed", "approved"):
        d = os.path.join(rules_dir, sub)
        for n in (os.listdir(d) if os.path.isdir(d) else []):
            m = re.match(r"^RULE-%s-(\d+)\.json$" % tag, n)
            if m:
                used.append(int(m.group(1)))
    return "RULE-%s-%03d" % (tag, max(used, default=0) + 1)


def build_messages(clauses, packets, fields, old_rule=None):
    parts = []
    for c in clauses:
        parts.append("CLAUSE: version 5.0 | volume_part %s | clause %s %s | page %s | source %s\n"
                     "CLAUSE TEXT:\n%s" % (c["volume_part"], c["clause"], c["title"], c["page"],
                                           c["source"], c["text"]))
    if old_rule and old_rule.get("layer") in fields:
        layer = old_rule["layer"]
        parts.append("FIELD INFO (layer %s):\n%s" % (layer, json.dumps(fields[layer], indent=1)))
    parts.append("KNOWN PACKETS: %s" % ", ".join(sorted(packets)))
    if old_rule:
        parts.append("OLD BSFUZZ RULE (unverified hint): %s" % json.dumps(
            {k: old_rule[k] for k in ("layer", "field", "semantic", "defined_values",
                                      "spec_reference", "old_verdict", "old_behavior")}))
    return [{"role": "system", "content": INSTRUCTIONS},
            {"role": "user", "content": "\n\n".join(parts)}]


def _log(rules_dir, entry):
    with io.open(os.path.join(rules_dir, "proposal_log.jsonl"), "a", encoding="utf-8",
                 newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def propose(reference, old_rule=None, llm=openai_chat, model=None, rules_dir=RULES_DIR,
            today=None, dry_run=False):
    """Draft one rule. Returns {"outcome": proposed|rejected|no_rule|error|dry_run, ...}."""
    model = model or default_model()
    today = today or datetime.date.today().isoformat()
    source = {"old_rule_index": old_rule["index"]} if old_rule else {"clause": reference}
    entry = {"date": today, "model": model, "source": source, "reference": reference}
    try:
        clauses = [find_clause(vp, c) for vp, c in parse_references(reference)]
    except ClauseError as exc:
        entry.update(outcome="error", errors=[str(exc)])
        if not dry_run:
            _log(rules_dir, entry)
        return entry
    packets, fields = known_packets(), field_info()
    messages = build_messages(clauses, packets, fields, old_rule)
    if dry_run:
        return dict(entry, outcome="dry_run", messages=messages)

    try:
        raw = llm(messages, model)
    except LLMError as exc:
        entry.update(outcome="error", errors=[str(exc)])
        _log(rules_dir, entry)
        return entry
    entry["raw_response"] = raw
    try:
        draft = json.loads(raw)
    except (TypeError, ValueError) as exc:
        entry.update(outcome="rejected", errors=["LLM reply is not JSON: %s" % exc])
        _log(rules_dir, entry)
        return entry
    if isinstance(draft, dict) and "no_rule" in draft:
        entry.update(outcome="no_rule", reason=str(draft["no_rule"]))
        _log(rules_dir, entry)
        return entry
    if not isinstance(draft, dict):
        entry.update(outcome="rejected", errors=["LLM reply is not a JSON object"])
        _log(rules_dir, entry)
        return entry

    # Code, not the LLM, controls identity, status and provenance.
    tag = LAYER_TAG.get(clauses[0]["volume_part"], "LL")
    draft["rule_format"] = "0.1"
    draft["rule_id"] = next_rule_id(tag, rules_dir)
    draft["status"] = "pending_review"
    draft["review"] = {"history": []}
    draft["provenance"] = dict(source, generated_by="openai:%s" % model, generated_on=today,
                               pipeline="phase-A")
    errors = check_proposal(draft, clauses, packets, fields)
    if errors:
        entry.update(outcome="rejected", errors=errors)
        _log(rules_dir, entry)
        return entry
    path = os.path.join(rules_dir, "proposed", draft["rule_id"] + ".json")
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(draft, indent=2, sort_keys=True) + "\n")
    entry.update(outcome="proposed", rule_id=draft["rule_id"], file=os.path.relpath(path, REPO))
    _log(rules_dir, entry)
    return entry


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):          # spec text has non-ASCII characters
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Phase A rule proposal (one LLM call per rule)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--old-rule", type=int, help="index of a rule in the old BSFuzz rule file")
    g.add_argument("--old-rules-all", action="store_true", help="every old rule (needs --limit)")
    g.add_argument("--clause", help='e.g. "Vol 3 Part H §2.3.4"')
    ap.add_argument("--limit", type=int, help="maximum number of LLM calls for --old-rules-all")
    ap.add_argument("--old-rules-file", default=OLD_RULES)
    ap.add_argument("--model", default=None, help="default: $OPENAI_MODEL or gpt-4o-mini")
    ap.add_argument("--dry-run", action="store_true", help="print the prompt, call nothing")
    args = ap.parse_args(argv)

    if args.clause:
        jobs = [(args.clause, None)]
    else:
        old = load_old_rules(args.old_rules_file)
        if args.old_rules_all:
            if not args.limit:
                ap.error("--old-rules-all needs --limit N (each proposal is a paid API call)")
            chosen = old[:args.limit]
        else:
            chosen = [old[args.old_rule]]
        jobs = [(o["spec_reference"], o) for o in chosen]
    for reference, old_rule in jobs:
        res = propose(reference, old_rule, model=args.model, dry_run=args.dry_run)
        if args.dry_run and res["outcome"] == "dry_run":
            for m in res["messages"]:
                print("=== %s ===\n%s\n" % (m["role"], m["content"]))
        else:
            print(json.dumps({k: v for k, v in res.items() if k != "raw_response"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
