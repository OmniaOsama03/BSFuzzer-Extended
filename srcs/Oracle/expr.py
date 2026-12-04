"""Three-valued evaluation of rule conditions over a normalized trace.

Every condition evaluates to TRUE, FALSE or UNKNOWN. UNKNOWN means the trace does not
contain enough evidence to decide; it is never silently treated as TRUE or FALSE.

Key evidence principle: *seeing* a packet is positive evidence, but *not seeing* one only
proves absence when the step's observation window is marked complete
(``observation_complete``). BSFuzz's current logs never mark windows complete, so
absence-based conditions evaluate to UNKNOWN on recorded fuzzing data.

No eval(), no I/O, no randomness: same inputs always give the same result.
"""

TRUE = "TRUE"
FALSE = "FALSE"
UNKNOWN = "UNKNOWN"


class EvalError(Exception):
    """A condition could not be evaluated because of a malformed value."""


def norm_packet(name):
    """Normalize packet names: BSFuzz drops the 'smp_' prefix in logs and seeds."""
    name = name.strip()
    return name[4:] if name.startswith("smp_") else name


def to_int(value):
    if isinstance(value, bool):
        raise EvalError("boolean is not a valid value: %r" % value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16)
        except ValueError:
            raise EvalError("not a hex value: %r" % value)
    raise EvalError("unsupported value type: %r" % (value,))


def compare(left, op, right):
    if op == "in":
        return left in [to_int(r) for r in right]
    r = to_int(right)
    if op == "==":
        return left == r
    if op == "!=":
        return left != r
    if op == "<":
        return left < r
    if op == "<=":
        return left <= r
    if op == ">":
        return left > r
    if op == ">=":
        return left >= r
    raise EvalError("unknown operator %r" % op)


class Context(object):
    """Read-only view of a trace for condition evaluation."""

    def __init__(self, trace):
        self.trace = trace
        self.steps = trace.get("steps", [])
        self.mutation = trace.get("mutation")
        src = trace.get("source", {})
        self.source = "%s:%s" % (src.get("file"), src.get("line")) if src.get("line") is not None \
            else str(src.get("file"))

    def select(self, at):
        """Return the list of selected steps, or None if the selection is unknown."""
        if at is None or at == "any":
            return list(self.steps)
        if at in ("mutated_step", "after_mutated"):
            if not self.mutation or self.mutation.get("step") is None:
                return None
            ms = self.mutation["step"]
            if at == "mutated_step":
                return [self.steps[ms]]
            return [s for s in self.steps if s["index"] > ms]
        if isinstance(at, int):
            return [self.steps[at]] if 0 <= at < len(self.steps) else None
        raise EvalError("invalid 'at': %r" % (at,))

    def step_evidence(self, step, condition):
        return {
            "condition": condition,
            "step": step["index"],
            "sent": step["sent"],
            "received": list(step["received"]),
            "source": self.source,
        }


def _all_complete(steps):
    return bool(steps) and all(s.get("observation_complete") is True for s in steps)


def evaluate_condition(cond, ctx):
    """Evaluate one condition. Returns (value, evidence_list, notes_list)."""
    kind, body = next(iter(cond.items()))

    if kind in ("all", "any"):
        results = [evaluate_condition(c, ctx) for c in body]
        values = [r[0] for r in results]
        notes = [n for r in results for n in r[2]]
        if kind == "all":
            if FALSE in values:
                value = FALSE
            elif UNKNOWN in values:
                value = UNKNOWN
            else:
                value = TRUE
        else:
            if TRUE in values:
                value = TRUE
            elif UNKNOWN in values:
                value = UNKNOWN
            else:
                value = FALSE
        evidence = [e for r in results if r[0] == value for e in r[1]] if value != UNKNOWN else []
        return value, evidence, notes

    if kind == "not":
        value, evidence, notes = evaluate_condition(body, ctx)
        flipped = {TRUE: FALSE, FALSE: TRUE, UNKNOWN: UNKNOWN}[value]
        return flipped, evidence, notes

    if kind == "fact_compare":
        from .scoped_facts import evaluate_fact
        return evaluate_fact(body, ctx)
    if kind in ("logical_context", "logical_order", "logical_rounds_before_stage2"):
        from .logical_evidence import evaluate_logical
        return evaluate_logical(kind, body, ctx)
    if kind == "configured_pairing":
        actual = ctx.trace.get("metadata", {}).get("pairing_type")
        if actual not in ("legency", "sc", "sc_passkey"):
            return UNKNOWN, [], ["configured pairing method unavailable"]
        return (TRUE if actual == body["value"] else FALSE), [], []
    if kind == "mutation":
        return _eval_mutation(body, ctx)
    if kind == "received":
        return _eval_received(body, ctx)
    if kind == "no_response":
        return _eval_no_response(body, ctx)
    if kind == "order":
        return _eval_order(body, ctx)
    if kind == "count":
        return _eval_count(body, ctx)
    if kind == "observed_received_field":
        return _eval_observed_received_field(body, ctx)
    if kind == "received_field":
        return _eval_received_field(body, ctx)
    raise EvalError("unknown condition kind %r" % kind)


def _eval_mutation(body, ctx):
    mut = ctx.mutation
    want_kind = body.get("kind")
    if mut is None:
        return (TRUE if want_kind == "none" else FALSE), [], []
    if want_kind == "none":
        return FALSE, [], []
    if want_kind is not None and mut.get("kind") != want_kind:
        return FALSE, [], []
    if "packet" in body and norm_packet(body["packet"]) != norm_packet(mut.get("packet", "")):
        return FALSE, [], []
    for key in ("layer", "field"):
        if key in body and body[key] != mut.get(key):
            return FALSE, [], []
    if "op" in body:
        if mut.get("kind") == "field":
            left = to_int(mut.get("value"))
        elif mut.get("kind") == "truncation":
            left = to_int(mut.get("length"))
        else:
            return UNKNOWN, [], ["mutation has no comparable value"]
        if not compare(left, body["op"], body["value"]):
            return FALSE, [], []
    ev = {"condition": "mutation", "mutation": dict(mut), "source": ctx.source}
    return TRUE, [ev], []


def _eval_received(body, ctx):
    pkt = norm_packet(body["packet"])
    steps = ctx.select(body.get("at"))
    if steps is None:
        return UNKNOWN, [], ["step selection %r unavailable in trace" % (body.get("at"),)]
    hits = [s for s in steps if pkt in [norm_packet(r) for r in s["received"]]]
    if hits:
        return TRUE, [ctx.step_evidence(s, "received:" + pkt) for s in hits], []
    if _all_complete(steps):
        return FALSE, [], []
    return UNKNOWN, [], ["%s not observed, but observation window not complete" % pkt]


def _eval_received_field(body, ctx):
    """Compare an observed scalar field; never turn missing evidence into FAIL.

    A condition is existential: TRUE if any *observed* matching packet has the
    requested field/value. False requires a complete observation window, so a
    received packet with a different field value alone is not proof of absence
    of some later packet carrying the expected value.
    """
    pkt = norm_packet(body["packet"])
    steps = ctx.select(body.get("at"))
    if steps is None:
        return UNKNOWN, [], ["step selection unavailable"]
    missing_value = False
    for step in steps:
        details = step.get("received_details")
        for i, name in enumerate(step["received"]):
            if norm_packet(name) != pkt:
                continue
            detail = details[i] if isinstance(details, list) and i < len(details) else None
            if not isinstance(detail, dict) or norm_packet(detail.get("packet", "")) != pkt:
                missing_value = True
                continue
            fields = detail.get("fields", {})
            if not isinstance(fields, dict) or body["field"] not in fields:
                missing_value = True
                continue
            value = fields[body["field"]]
            if compare(value, body["op"], body["value"]):
                evidence = ctx.step_evidence(step, "received_field:%s.%s" % (pkt, body["field"]))
                evidence["observed_value"] = value
                evidence["details_source"] = detail.get("source")
                return TRUE, [evidence], []
    if _all_complete(steps) and not missing_value:
        # Only a complete observation window can exclude a future match.
        # If the packet was seen but the requested field was never recorded,
        # even a complete window cannot resolve the value.
        return FALSE, [], []
    return UNKNOWN, [], ["received field %s.%s not proven from available evidence"
                         % (pkt, body["field"])]


def _eval_no_response(body, ctx):
    steps = ctx.select(body.get("at"))
    if steps is None:
        return UNKNOWN, [], ["step selection %r unavailable in trace" % (body.get("at"),)]
    busy = [s for s in steps if s["received"]]
    if busy:
        return FALSE, [], []
    if _all_complete(steps):
        return TRUE, [ctx.step_evidence(s, "no_response") for s in steps], []
    return UNKNOWN, [], ["no packet observed, but observation window not complete "
                         "('empty' does not prove silence)"]


def _eval_order(body, ctx):
    first, second = [norm_packet(p) for p in body["sequence"]]
    steps = ctx.select(body.get("at"))
    if steps is None:
        return UNKNOWN, [], ["step selection %r unavailable in trace" % (body.get("at"),)]
    events = []
    for s in steps:
        for pos, name in enumerate(s["received"]):
            events.append((s["index"], pos, norm_packet(name), s))
    # Legacy default compares first recorded occurrences. The explicit
    # existential mode checks distinct observed events, not round pairing.
    if body.get("mode", "first_observed") == "exists":
        earlier = None
        for event in events:
            if event[2] == second and earlier is not None:
                return TRUE, [ctx.step_evidence(earlier[3], "order:" + first),
                              ctx.step_evidence(event[3], "order:" + second)], []
            if event[2] == first and earlier is None:
                earlier = event
        if _all_complete(steps):
            return FALSE, [], []
        return UNKNOWN, [], ["no ordered pair established in incomplete observation"]
    i1 = next((k for k, e in enumerate(events) if e[2] == first), None)
    i2 = next((k for k, e in enumerate(events) if e[2] == second), None)
    if i1 is not None and i2 is not None:
        if i1 < i2:
            ev = [ctx.step_evidence(events[i1][3], "order:" + first),
                  ctx.step_evidence(events[i2][3], "order:" + second)]
            return TRUE, ev, []
        ev = [ctx.step_evidence(events[i2][3], "order:" + second),
              ctx.step_evidence(events[i1][3], "order:" + first)]
        return FALSE, ev, []
    if _all_complete(steps):
        return FALSE, [], []
    return UNKNOWN, [], ["order %s<%s undetermined: packet(s) not observed" % (first, second)]


def _eval_count(body, ctx):
    pkt = norm_packet(body["received"])
    steps = ctx.select(body.get("at"))
    if steps is None:
        return UNKNOWN, [], ["step selection %r unavailable in trace" % (body.get("at"),)]
    hits = [s for s in steps for r in s["received"] if norm_packet(r) == pkt]
    seen = len(hits)
    op, want = body["op"], body["value"]
    ev = [ctx.step_evidence(s, "count:" + pkt) for s in sorted({id(h): h for h in hits}.values(),
                                                                 key=lambda x: x["index"])]
    if _all_complete(steps):
        return (TRUE if compare(seen, op, want) else FALSE), ev, []
    # Incomplete observation: the true count is >= seen.
    want_i = to_int(want)
    if op in (">", ">=") and compare(seen, op, want):
        return TRUE, ev, []
    if op == "!=" and seen > want_i:
        return TRUE, ev, []
    if op in ("<", "<=") and not compare(seen, op, want):
        return FALSE, ev, []
    if op == "==" and seen > want_i:
        return FALSE, ev, []
    return UNKNOWN, [], ["count of %s undetermined: observation window not complete" % pkt]


def _eval_observed_received_field(body, ctx):
    """Check one explicitly identified recorded RX event, not a whole window.

    Integer position is zero-based in one step's received list (not an on-air
    index). unique_matching selects exactly one recorded packet of the specified
    type across the selected scope. Missing or ambiguous identity is UNKNOWN;
    neither selector makes a claim about unobserved packets or session compliance.
    """
    steps = ctx.select(body["at"])
    if steps is None:
        return UNKNOWN, [], ["observation scope unavailable"]
    pos = body["position"]
    if pos == "unique_matching":
        matches = [(step, i) for step in steps for i, name in enumerate(step["received"])
                   if norm_packet(name) == norm_packet(body["packet"])]
        if len(matches) != 1:
            return UNKNOWN, [], ["matching observed packet missing or ambiguous"]
        step, pos = matches[0]
    else:
        if len(steps) != 1:
            return UNKNOWN, [], ["single step unavailable"]
        step = steps[0]
    details = step.get("received_details", [])
    if pos >= len(step["received"]) or pos >= len(details):
        return UNKNOWN, [], ["recorded response occurrence unavailable"]
    detail = details[pos]
    if norm_packet(detail["packet"]) != norm_packet(body["packet"]):
        return UNKNOWN, [], ["recorded response occurrence has a different packet type"]
    if body["field"] not in detail["fields"]:
        return UNKNOWN, [], ["recorded response field unavailable"]
    value = detail["fields"][body["field"]]
    evidence = ctx.step_evidence(step, "observed_received_field")
    evidence.update({"received_position": pos, "packet": detail["packet"],
                     "field": body["field"], "observed_value": value,
                     "details_source": detail["source"]})
    if "mask" in body:
        # A mask is explicitly an octet bit-field operation. Never mask a corrupt
        # or out-of-width recorded value into a seemingly valid one.
        if type(value) is not int or not 0 <= value <= 255:
            return UNKNOWN, [], ["masked comparison requires a recorded octet"]
        evidence["mask"] = body["mask"]
        value = value & body["mask"]
        evidence["masked_value"] = value
    return (TRUE if compare(value, body["op"], body["value"]) else FALSE), [evidence], []
