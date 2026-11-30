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

The format records received packets by *name only* and never proves that an observation
window was complete, so every step gets observation_complete=False. Anything that does not
match these formats raises TraceError; nothing is guessed.
"""

import json
import re

from ..schema import TRACE_FORMAT

_GROUPS_RE = re.compile(r"^\(([^()]*)\)(,\(([^()]*)\))*$")
_GROUP_RE = re.compile(r"\(([^()]*)\)")
_TRUNC_RE = re.compile(r"^\s*([A-Za-z0-9_]+) truncated to (\d+) bytes\s*$")
_STATE_PKT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*_pkt$")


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
            if isinstance(mutation_step, bool) or mutation_step not in candidates:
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
        if isinstance(mutation_step, bool) or mutation_step not in candidates:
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
    return {
        "trace_format": TRACE_FORMAT,
        "source": {"file": source_file, "line": line_no, "kind": "semfuzz",
                   "log": record.get("log"), "time": record.get("time")},
        "metadata": {"pairing_type": record.get("pairing_type"), "target": None,
                     "fuzz_result": record.get("fuzz_result")},
        "mutation": _parse_mutation(record.get("mutation"), sent, record.get("mutation_step")),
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
