"""Read BSFuzzer's original LLM-generated field rules (e.g. result/log_file/Esp32/answer_result1.json).

The file is a sequence of pretty-printed JSON objects (not JSON lines). Each names a layer,
a field, a spec reference and a prose verdict. They are UNVERIFIED LLM opinions: they are
used only as a to-do list of clauses to analyse, never as rules.
"""

import io
import json
import re

_INFO_RE = re.compile(r"layer_name:\s*(\w+),\s*field_name:\s*(\w+),\s*semantic:\s*(.*?),\s*defined_values:\s*(.*)$",
                      re.S)


def load_old_rules(path):
    with io.open(path, encoding="utf-8") as fh:
        text = fh.read()
    decoder, pos, rules = json.JSONDecoder(), 0, []
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return rules
        obj, pos = decoder.raw_decode(text, pos)      # ValueError on malformed input
        info = obj.get("info_str", "")
        m = _INFO_RE.search(info)
        check = obj.get("ProtocolComplianceCheck") or {}
        rules.append({
            "index": len(rules),
            "layer": m.group(1) if m else None,
            "field": m.group(2) if m else None,
            "semantic": m.group(3).strip() if m else info,
            "defined_values": " ".join(m.group(4).split()) if m else "",
            "spec_reference": check.get("SpecReference"),
            "old_verdict": check.get("Verdict"),
            "old_behavior": obj.get("ExpectedDeviceBehavior"),
        })
