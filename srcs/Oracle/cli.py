"""Command-line entry point for the deterministic oracle.

Run from the repository's ``srcs`` directory (or with ``srcs`` on PYTHONPATH):

    python -m Oracle.cli --rules ../rules/approved \
        --semfuzz ../result/log_file/Esp32/semfuzz_output.json \
        --evidence-type recorded --out ../result/oracle_report.jsonl

Writes one JSON report per input line (sorted keys) and a summary to stderr.
"""

import argparse
import collections
import io
import json
import os
import sys

from .adapters import TraceError, normalize_semfuzz_line
from .evaluator import error_report, evaluate
from .rules import load_rules
from .schema import EVIDENCE_TYPES


def main(argv=None):
    ap = argparse.ArgumentParser(description="BSFuzzer-Extended deterministic oracle")
    ap.add_argument("--rules", required=True, help="directory of approved rule JSON files")
    ap.add_argument("--semfuzz", required=True, help="SemFuzz output file (JSON lines)")
    ap.add_argument("--line", type=int, help="evaluate only this 1-based line")
    ap.add_argument("--evidence-type", required=True, choices=EVIDENCE_TYPES)
    ap.add_argument("--out", help="output JSONL file (default: stdout)")
    ap.add_argument("--require-approved-rules", action="store_true",
                    help="Refuse empty or partially rejected rule sets")
    args = ap.parse_args(argv)

    loaded = load_rules(args.rules)
    for rej in loaded.rejected:
        sys.stderr.write("rule rejected: %s: %s\n" % (rej["file"], "; ".join(rej["reasons"])))

    if args.require_approved_rules and (not loaded.admitted or loaded.rejected):
        sys.stderr.write("Strict rule-set gate failed: empty or rejected rules\n")
        return 2

    source_name = os.path.basename(args.semfuzz)
    out = io.open(args.out, "w", encoding="utf-8", newline="\n") if args.out else sys.stdout
    counts = collections.Counter()
    try:
        with io.open(args.semfuzz, "r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, 1):
                if args.line is not None and line_no != args.line:
                    continue
                if not line.strip():
                    continue
                try:
                    trace = normalize_semfuzz_line(line, source_name, line_no)
                    report = evaluate(trace, loaded.admitted, args.evidence_type, loaded.ruleset)
                except TraceError as exc:
                    report = error_report("%s:%d" % (source_name, line_no),
                                          ["trace error: %s" % exc], args.evidence_type,
                                          loaded.ruleset)
                counts[report["verdict"]] += 1
                out.write(json.dumps(report, sort_keys=True) + "\n")
    finally:
        if args.out:
            out.close()
    sys.stderr.write("rules admitted: %d, rejected: %d; verdicts: %s\n" % (
        len(loaded.admitted), len(loaded.rejected),
        ", ".join("%s=%d" % kv for kv in sorted(counts.items()))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
