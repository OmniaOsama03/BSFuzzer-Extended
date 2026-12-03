"""Adapter: one line of BSFuzz SemFuzz output -> normalized trace (format v0.1).

SemFuzz (srcs/Test_Seq_Generation/SemFuzz.py, Fuzz_Session.fuzz) appends one JSON object
per line to fuzz["output_file_path"] with keys base_path, outputs, mutation, fuzz_result,
time, log. Observed formats (result/log_file/Esp32/semfuzz_output.json):

* base_path: "(pkt_a),(pkt_b),..."            one sent packet per step
* outputs:   "(rsp1,rsp2),(empty),..."        received packet names per step; "empty" = none
* mutation:  "pkt,layer,field,hexvalue"       field mutation
             "pkt truncated to N bytes"       truncation mutation
             "pkt_name_pkt"                   state-level sequence mutation identifier
             null                             no mutation metadata

The legacy ``outputs`` field records received packet names. When the same record
also contains a matching, structured ``fuzz_result`` packet report, a small set
of nonsecret scalar fields can be recovered for the mutated step. This is
positive evidence ONLY, never evidence of a complete observation window.
Every step still gets observation_complete=False. Anything that does not
match these formats raises TraceError; nothing is guessed.
"""

import json
import re

from ..schema import TRACE_FORMAT

_GROUPS_RE = re.compile(r"^\(([^()]*)\)(,\(([^()]*)\))*$")
_GROUP_RE = re.compile(r"\(([^()]*)\)")
_TRUNC_RE = re.compile(r"^\s*([A-Za-z0-9_]+) truncated to (\d+) bytes\s*$")
_STATE_PKT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*_pkt$")


# These are SCAPY layer names from the human-readable fuzz_result report, not
# the SemFuzz normalized names. Keep the mapping explicit; unrecognized reports
# cannot safely be assigned to a step.
_RESPONSE_PACKET_NAMES = {
    "SM_Pairing_Request": "pairing_request_pkt",
    "SM_Pairing_Response": "pairing_response_pkt",
    "SM_Failed": "pairing_failed_pkt",
    "SM_Security_Request": "security_request_pkt",
    "LL_UNKNOWN_RSP": "ll_unknown_rsp_pkt",
}
# Do not copy public/private keys, random values, addresses, or other sensitive
# fields into the diagnostic evidence. Expand deliberately if a rule needs more.
_SAFE_FIELDS = frozenset({
    "reason", "auth_req", "iocap", "oob", "authentication", "max_key_size",
    "initiator_key_distribution", "responder_key_distribution", "code",
})
_PACKET_REPORT = re.compile(r"^The (\d+) packet name: ([A-Za-z][A-Za-z0-9_]*)$", re.MULTILINE)
_SCALAR_FIELD = re.compile(r"^  ([a-z][a-z0-9_]*): (0[xX][0-9a-fA-F]+|[0-9]+)$")
_COUNT_REPORT = re.compile(r"^Total response packets number: (\d+)\s*(?:\n|$)")


def _safe_response_details(fuzz_result, received):
    """Return aligned, corroborated diagnostic details, or None.

    Only the response names *already* present in outputs count as packet events.
    The human-readable report can enrich those events when its packet count,
    order, and exact packet names agree. Never guess missing events or fields.
    """
    if not isinstance(fuzz_result, str) or not _COUNT_REPORT.match(fuzz_result):
        return None
    matches = list(_PACKET_REPORT.finditer(fuzz_result))
    count = int(_COUNT_REPORT.match(fuzz_result).group(1))
    if count != len(received) or len(matches) != count or count == 0:
        return None
    details = []
    for index, match in enumerate(matches):
        reported = _RESPONSE_PACKET_NAMES.get(match.group(2))
        if int(match.group(1)) != index + 1 or reported != received[index]:
            return None
        end = matches[index + 1].start() if index + 1 < count else len(fuzz_result)
        fields = {}
        for line in fuzz_result[match.end():end].splitlines():
            m = _SCALAR_FIELD.fullmatch(line)
            if m and m.group(1) in _SAFE_FIELDS:
                value = int(m.group(2), 16 if m.group(2).lower().startswith("0x") else 10)
                if m.group(1) in fields and fields[m.group(1)] != value:
                    return None  # contradictory diagnostic report
                fields[m.group(1)] = value
        details.append({"packet": reported, "fields": fields, "source": "fuzz_result"})
    return details


class TraceError(ValueError):
    """The input could not be converted into a valid normalized trace."""


def _split_groups(text, what):
    if not isinstance(text, str) or not _GROUPS_RE.match(text.strip()):
        raise TraceError("%s is not a list of '(...)' groups: %r" % (what, text))
    return [[p.strip() for p in g.split(",") if p.strip()] for g in _GROUP_RE.findall(text)]


def _parse_mutation(raw, sent, mutation_step=None):
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise TraceError("mutation must be a string or null: %r" % (raw,))
    m = _TRUNC_RE.match(raw)
    if m:
        mutation = {"kind": "truncation", "packet": m.group(1), "length": int(m.group(2))}
    elif _STATE_PKT_RE.fullmatch(raw.strip()):
        # In SemFuzz.fuzz(), state-level mutation is recorded as the packet_name
        # label for a modified *sequence*, not as a mutated field or one step.
        mutation = {"kind": "state", "packet": raw.strip()}
    else:
        parts = [p.strip() for p in raw.split(",")]
        if len(parts) != 4 or not all(parts):
            raise TraceError("unrecognized mutation format: %r" % raw)
        try:
            int(parts[3], 16)
        except ValueError:
            raise TraceError("mutation value is not hex: %r" % raw)
        mutation = {"kind": "field", "packet": parts[0], "layer": parts[1],
                    "field": parts[2], "value": parts[3]}
    mutation["raw"] = raw
    candidates = [i for i, name in enumerate(sent) if name == mutation["packet"]]
    mutation["step_candidates"] = candidates
    if mutation["kind"] == "state":
        # A state mutation changes the packet sequence; there is no reliably
        # identifiable individual "mutated step" in the old saved format.
        # The target packet might also be absent (e.g., removed from the path).
        if mutation_step is not None:
            if type(mutation_step) is not int or mutation_step not in candidates:
                raise TraceError("mutation_step %r does not point at %r"
                                 % (mutation_step, mutation["packet"]))
            mutation["step"] = mutation_step
        else:
            mutation["step"] = None
        return mutation
    if not candidates:
        raise TraceError("mutated packet %r not in base_path" % mutation["packet"])
    if mutation_step is not None:
        # newer SemFuzz records name the mutated step explicitly (BSFuzzer-Extended)
        if type(mutation_step) is not int or mutation_step not in candidates:
            raise TraceError("mutation_step %r does not point at %r"
                             % (mutation_step, mutation["packet"]))
        mutation["step"] = mutation_step
    else:
        mutation["step"] = candidates[0] if len(candidates) == 1 else None
    return mutation


def normalize_semfuzz_record(record, source_file, line_no):
    """Normalize an already-parsed SemFuzz record (dict)."""
    if not isinstance(record, dict):
        raise TraceError("record is not a JSON object: %r" % (record,))
    for key in ("base_path", "outputs"):
        if key not in record:
            raise TraceError("record lacks %r" % key)
    sent_groups = _split_groups(record["base_path"], "base_path")
    out_groups = _split_groups(record["outputs"], "outputs")
    if len(sent_groups) != len(out_groups):
        raise TraceError("base_path has %d steps but outputs has %d"
                         % (len(sent_groups), len(out_groups)))
    sent = []
    for i, g in enumerate(sent_groups):
        if len(g) != 1:
            raise TraceError("base_path step %d must name exactly one packet: %r" % (i, g))
        sent.append(g[0])
    steps = []
    for i, (s, rec) in enumerate(zip(sent, out_groups)):
        received = [r for r in rec if r != "empty"]
        if "empty" in rec and received:
            raise TraceError("outputs step %d mixes 'empty' with packets: %r" % (i, rec))
        steps.append({"index": i, "sent": s, "received": received,
                      "observation_complete": False})
    # Fuzz result is a diagnostic report for the *mutated* step only.
    # Its index must be unambiguous and independently match outputs.
    mutation = _parse_mutation(record.get("mutation"), sent, record.get("mutation_step"))
    ms = (mutation or {}).get("step")
    if ms is not None:
        details = _safe_response_details(record.get("fuzz_result"), steps[ms]["received"])
        if details is not None:
            steps[ms]["received_details"] = details
    return {
        "trace_format": TRACE_FORMAT,
        "source": {"file": source_file, "line": line_no, "kind": "semfuzz",
                   "log": record.get("log"), "time": record.get("time")},
        "metadata": {"pairing_type": record.get("pairing_type"), "target": None,
                     "fuzz_result": record.get("fuzz_result")},
        "mutation": mutation,
        "steps": steps,
    }


def normalize_semfuzz_line(line, source_file, line_no):
    """Normalize one raw text line of a SemFuzz output file."""
    text = line.strip()
    if not text:
        raise TraceError("empty line")
    try:
        record = json.loads(text)
    except ValueError as exc:
        raise TraceError("invalid JSON: %s" % exc)
    return normalize_semfuzz_record(record, source_file, line_no)
