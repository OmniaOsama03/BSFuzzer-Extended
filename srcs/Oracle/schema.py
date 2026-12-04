"""Hand-written validators for the BSFuzzer-Extended rule and trace formats (v0.1).

Stdlib only. Each validator returns a list of human-readable error strings; an empty
list means the document is valid. Validation is strict: unknown condition kinds and
unknown keys inside conditions are errors, so a typo can never silently weaken a rule.
"""

import re

from .logical_evidence import validate_logical_evidence, condition_errors

RULE_FORMAT = "0.1"
TRACE_FORMAT = "0.1"

RULE_STATUSES = ("pending_review", "approved", "rejected")
REVIEW_DECISIONS = ("approved", "rejected", "changes_requested")
EVIDENCE_TYPES = ("synthetic", "recorded", "hardware")

OPS = ("==", "!=", "<", "<=", ">", ">=", "in")
AT_KEYWORDS = ("mutated_step", "after_mutated", "any")
OBSERVATION_REQUIREMENTS = ("complete_window",)

RULE_ID_RE = re.compile(r"^RULE-[A-Z0-9]+-[0-9]{3,}$")

# Allowed keys per condition kind (besides the kind key itself).
_CONDITION_KINDS = {
    "fact_compare": {"left", "op", "right"},
    "all": None,            # list of conditions
    "any": None,            # list of conditions
    "not": None,            # single condition
    "mutation": {"kind", "packet", "layer", "field", "op", "value"},
    "received": {"packet", "at"},
    "received_field": {"packet", "field", "op", "value", "at"},
    "observed_received_field": {"packet", "field", "op", "value", "at", "position", "mask"},
    "no_response": {"at"},
    "order": {"sequence", "at", "mode"},
    "configured_pairing": {"value"},
    "count": {"received", "at", "op", "value"},
    "logical_context": {"dut_role", "negotiated_method", "passkey_bits"},
    "logical_order": {"first", "second", "scope"},
    "logical_rounds_before_stage2": {"required"},
}


def _is_str(v):
    return isinstance(v, str) and v != ""


def _check_at(at, path, errors):
    if at is None:
        return
    if isinstance(at, bool) or not (isinstance(at, int) or at in AT_KEYWORDS):
        errors.append("%s.at must be an int or one of %s" % (path, list(AT_KEYWORDS)))
    elif isinstance(at, int) and at < 0:
        errors.append("%s.at must be >= 0" % path)


def _check_op_value(body, path, errors, required):
    has_op = "op" in body
    has_val = "value" in body
    if required and not (has_op and has_val):
        errors.append("%s requires 'op' and 'value'" % path)
    if has_op != has_val:
        errors.append("%s: 'op' and 'value' must be given together" % path)
    if has_op and body["op"] not in OPS:
        errors.append("%s.op %r not in %s" % (path, body["op"], list(OPS)))
    if has_val:
        val = body["value"]
        vals = val if (has_op and body["op"] == "in") else [val]
        if has_op and body["op"] == "in" and not isinstance(val, list):
            errors.append("%s.value must be a list for op 'in'" % path)
            vals = []
        for v in vals:
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                errors.append("%s.value entries must be int or hex string" % path)
            elif isinstance(v, str):
                try:
                    int(v, 16)
                except ValueError:
                    errors.append("%s.value %r is not a hex string" % (path, v))


def validate_condition(cond, path="condition"):
    """Validate one condition (recursively). Returns a list of errors."""
    errors = []
    if not isinstance(cond, dict) or len(cond) != 1:
        return ["%s must be an object with exactly one condition kind" % path]
    kind, body = next(iter(cond.items()))
    if kind not in _CONDITION_KINDS:
        return ["%s: unknown condition kind %r" % (path, kind)]
    sub = "%s.%s" % (path, kind)
    if kind in ("all", "any"):
        if not isinstance(body, list) or not body:
            return ["%s must be a non-empty list" % sub]
        for i, c in enumerate(body):
            errors += validate_condition(c, "%s[%d]" % (sub, i))
        return errors
    if kind == "not":
        return validate_condition(body, sub)
    if not isinstance(body, dict):
        return ["%s must be an object" % sub]
    allowed = set(_CONDITION_KINDS[kind])
    unknown = sorted(set(body) - allowed)
    if unknown:
        errors.append("%s: unknown keys %s" % (sub, unknown))
    _check_at(body.get("at"), sub, errors)
    if kind == "fact_compare":
        from .scoped_facts import condition_errors as fact_errors
        errors.extend(sub + ": " + e for e in fact_errors(body))
    elif kind == "mutation":
        if "kind" in body and body["kind"] not in ("field", "truncation", "state", "none"):
            errors.append("%s.kind must be field|truncation|state|none" % sub)
        for k in ("packet", "layer", "field"):
            if k in body and not _is_str(body[k]):
                errors.append("%s.%s must be a non-empty string" % (sub, k))
        _check_op_value(body, sub, errors, required=False)
    elif kind == "received":
        if not _is_str(body.get("packet")):
            errors.append("%s.packet must be a non-empty string" % sub)
    elif kind in ("received_field", "observed_received_field"):
        for k in ("packet", "field"):
            if not _is_str(body.get(k)):
                errors.append("%s.%s must be a non-empty string" % (sub, k))
        _check_op_value(body, sub, errors, required=True)
        if kind == "observed_received_field":
            if "mask" in body and (type(body["mask"]) is not int or not 1 <= body["mask"] <= 255):
                errors.append("%s.mask must be a nonzero integer octet mask" % sub)
            position = body.get("position")
            at = body.get("at")
            if position == "unique_matching":
                if not (type(at) is int and at >= 0 or at in AT_KEYWORDS):
                    errors.append("%s.at must select explicit observation scope" % sub)
            else:
                if type(position) is not int or position < 0:
                    errors.append("%s.position must be a nonnegative integer or unique_matching" % sub)
                if not (type(at) is int and at >= 0 or at == "mutated_step"):
                    errors.append("%s.at must select one explicit step" % sub)
    elif kind in ("logical_context", "logical_order", "logical_rounds_before_stage2"):
        errors.extend(sub + ": " + e for e in condition_errors(kind, body))
    elif kind == "configured_pairing":
        if body.get("value") not in ("legency", "sc", "sc_passkey"):
            errors.append("%s.value must be a known configured pairing type" % sub)
    elif kind == "order":
        if body.get("mode", "first_observed") not in ("first_observed", "exists"):
            errors.append("%s.mode must be first_observed or exists" % sub)
        seq = body.get("sequence")
        if not (isinstance(seq, list) and len(seq) == 2 and all(_is_str(s) for s in seq)):
            errors.append("%s.sequence must be a list of two packet names" % sub)
    elif kind == "count":
        if not _is_str(body.get("received")):
            errors.append("%s.received must be a non-empty string" % sub)
        _check_op_value(body, sub, errors, required=True)
        if body.get("op") == "in":
            errors.append("%s.op 'in' is not supported for count" % sub)
        v = body.get("value")
        if isinstance(v, str) or isinstance(v, bool):
            errors.append("%s.value must be an integer" % sub)
    return errors


def validate_rule(rule):
    """Validate a rule document against rule format v0.1."""
    errors = []
    if not isinstance(rule, dict):
        return ["rule must be a JSON object"]
    if rule.get("rule_format") != RULE_FORMAT:
        errors.append("rule_format must be %r" % RULE_FORMAT)
    rid = rule.get("rule_id")
    if not (isinstance(rid, str) and RULE_ID_RE.match(rid)):
        errors.append("rule_id must match %s" % RULE_ID_RE.pattern)
    for k in ("requirement_id", "title"):
        if not _is_str(rule.get(k)):
            errors.append("%s must be a non-empty string" % k)
    if "description" in rule and not isinstance(rule["description"], str):
        errors.append("description must be a string")

    spec = rule.get("spec")
    if not isinstance(spec, dict):
        errors.append("spec must be an object")
    else:
        for k in ("version", "volume_part", "clause", "text", "source"):
            if not _is_str(spec.get(k)):
                errors.append("spec.%s must be a non-empty string" % k)
        if "page" in spec and not isinstance(spec["page"], (str, int)):
            errors.append("spec.page must be a string or int")

    for key in ("preconditions", "required_events"):
        val = rule.get(key)
        if not isinstance(val, list):
            errors.append("%s must be a list" % key)
            continue
        for i, c in enumerate(val):
            errors += validate_condition(c, "%s[%d]" % (key, i))

    vc = rule.get("verdict_conditions")
    if not isinstance(vc, dict):
        errors.append("verdict_conditions must be an object")
    else:
        unknown = sorted(set(vc) - {"pass", "fail", "inconclusive"})
        if unknown:
            errors.append("verdict_conditions: unknown keys %s" % unknown)
        for k in ("pass", "fail"):
            if k not in vc:
                errors.append("verdict_conditions.%s is required" % k)
        for k in ("pass", "fail", "inconclusive"):
            if k in vc:
                errors += validate_condition(vc[k], "verdict_conditions.%s" % k)

    obs = rule.get("observation_requirements", [])
    if not isinstance(obs, list) or any(o not in OBSERVATION_REQUIREMENTS for o in obs):
        errors.append("observation_requirements must be a list of %s" % list(OBSERVATION_REQUIREMENTS))

    if rule.get("status") not in RULE_STATUSES:
        errors.append("status must be one of %s" % list(RULE_STATUSES))

    prov = rule.get("provenance")
    if not isinstance(prov, dict) or not _is_str(prov.get("generated_by")):
        errors.append("provenance.generated_by must be a non-empty string")

    review = rule.get("review")
    if not isinstance(review, dict) or not isinstance(review.get("history"), list):
        errors.append("review.history must be a list")
    else:
        for i, h in enumerate(review["history"]):
            p = "review.history[%d]" % i
            if not isinstance(h, dict):
                errors.append("%s must be an object" % p)
                continue
            if h.get("decision") not in REVIEW_DECISIONS:
                errors.append("%s.decision must be one of %s" % (p, list(REVIEW_DECISIONS)))
            for k in ("by", "on"):
                if not _is_str(h.get(k)):
                    errors.append("%s.%s must be a non-empty string" % (p, k))
    return errors


def validate_trace(trace):
    """Validate a normalized trace against trace format v0.1."""
    errors = []
    if not isinstance(trace, dict):
        return ["trace must be a JSON object"]
    if trace.get("trace_format") != TRACE_FORMAT:
        errors.append("trace_format must be %r" % TRACE_FORMAT)
    src = trace.get("source")
    if not isinstance(src, dict) or not _is_str(src.get("file")):
        errors.append("source.file must be a non-empty string")
    if "metadata" in trace and not isinstance(trace["metadata"], dict):
        errors.append("metadata must be an object")
    steps = trace.get("steps")
    if not isinstance(steps, list):
        errors.append("steps must be a list")
        steps = []
    for i, s in enumerate(steps):
        p = "steps[%d]" % i
        if not isinstance(s, dict):
            errors.append("%s must be an object" % p)
            continue
        if type(s.get("index")) is not int or s["index"] != i:
            errors.append("%s.index must equal %d" % (p, i))
        if not _is_str(s.get("sent")):
            errors.append("%s.sent must be a non-empty string" % p)
        rec = s.get("received")
        if not isinstance(rec, list) or not all(_is_str(r) for r in rec):
            errors.append("%s.received must be a list of packet names" % p)
        if not isinstance(s.get("observation_complete"), bool):
            errors.append("%s.observation_complete must be a boolean" % p)
        # Optional extension: per-packet values corroborated by fuzz_result.
        # A missing field is not the same as a known field with a bad value.
        if "received_details" in s:
            details = s["received_details"]
            if not isinstance(details, list) or not isinstance(rec, list) or len(details) != len(rec):
                errors.append("%s.received_details must align with received" % p)
            else:
                for j, detail in enumerate(details):
                    dp = "%s.received_details[%d]" % (p, j)
                    if not isinstance(detail, dict) or detail.get("packet") != rec[j]:
                        errors.append("%s.packet must match received[%d]" % (dp, j))
                        continue
                    fields = detail.get("fields")
                    if not isinstance(fields, dict) or not all(
                        _is_str(k) and isinstance(v, int) and not isinstance(v, bool)
                        for k, v in fields.items()
                    ):
                        errors.append("%s.fields must map names to integers" % dp)
                    source = detail.get("source")
                    if source == "campaign_protocol_event":
                        if not isinstance(src, dict) or src.get("kind") != "campaign_probe":
                            errors.append("%s campaign detail requires campaign_probe source" % dp)
                        if type(detail.get("frame_position")) is not int or detail["frame_position"] < 0 or detail.get("direction") != "host_rx":
                            errors.append("%s invalid campaign frame provenance" % dp)
                    elif source != "fuzz_result":
                        errors.append("%s.source must be fuzz_result or campaign_protocol_event" % dp)
    if "scoped_facts" in trace:
        from .scoped_facts import validate_scoped_facts
        errors.extend(validate_scoped_facts(trace["scoped_facts"]))
    if "logical_evidence" in trace:
        errors.extend(validate_logical_evidence(trace["logical_evidence"]))
    mut = trace.get("mutation")
    if mut is not None:
        if not isinstance(mut, dict):
            errors.append("mutation must be an object or null")
        else:
            if mut.get("kind") not in ("field", "truncation", "state"):
                errors.append("mutation.kind must be field|truncation|state")
            if not _is_str(mut.get("packet")):
                errors.append("mutation.packet must be a non-empty string")
            st = mut.get("step")
            if st is not None and (isinstance(st, bool) or not isinstance(st, int)
                                   or not 0 <= st < len(steps)):
                errors.append("mutation.step must be null or a valid step index")
            elif st is not None and isinstance(steps[st], dict) and mut.get("packet") != steps[st].get("sent"):
                errors.append("mutation.step must identify the named sent packet")
    return errors
