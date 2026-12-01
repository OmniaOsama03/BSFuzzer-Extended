#!/usr/bin/env python3
"""Audit execution accounting of ONE BSFuzzer run; no BLE/LLM calls.

Point this at a fresh per-run legacy result JSONL and its .execution.jsonl
sidecar. Exits nonzero for duplicate/mismatched records. Never infers that a
run was fully completed solely from the number of recorded rows.
"""
import argparse
from collections import Counter
import json
from pathlib import Path


def read_jsonl(path):
    with Path(path).open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if line.strip():
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Bad JSON in {path} at line {number}") from exc
                if not isinstance(obj, dict):
                    raise ValueError(f"Expected object in {path} line {number}")
                yield obj


def summarize(events, results):
    events = list(events)
    results = list(results)
    keyed = {}
    problems = []
    for event in events:
        key = (event.get("branch"), event.get("candidate_index"))
        if key in keyed:
            problems.append(f"duplicate execution event: {key}")
        keyed[key] = event
        if event.get("status") not in {"executed", "skipped", "failed", "interrupted", "excluded_by_resume"}:
            problems.append(f"unrecognized status: {key}")

    legacy_counts = Counter()
    for row in results:
        branch = "field" if "mutation_step" in row else "state"
        legacy_counts[(branch, row.get("log"))] += 1
    for key, occurrences in legacy_counts.items():
        if occurrences != 1:
            problems.append(f"duplicate legacy result: {key}")
        event = keyed.get(key)
        if event is None:
            problems.append(f"legacy result without execution event: {key}")
        elif event.get("status") != "executed":
            problems.append(f"legacy result status not executed: {key}")
    for key, event in keyed.items():
        if event.get("status") == "executed" and legacy_counts.get(key, 0) != 1:
            problems.append(f"executed event lacks legacy result: {key}")

    return {
        "total_candidate_events": len(events),
        "status_counts": dict(sorted(Counter(x.get("status") for x in events).items())),
        "branch_counts": dict(sorted(Counter(x.get("branch") for x in events).items())),
        "reason_counts": dict(sorted(Counter(x.get("reason") for x in events).items())),
        "transmission_flags": dict(sorted(Counter(x.get("transmission") for x in events).items())),
        "legacy_results": len(results),
        "accounting_errors": problems,
        "run_completion": "not_inferable_from_records_alone",
        "notes": [
            "Candidate counts are not transmitted-packet counts.",
            "attempted means the software called send, not that RF delivery was proved.",
            "Absent XML metadata is not proof of invalid BLE mutations.",
            "This report does not determine Bluetooth compliance, coverage or faults.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, required=True, help="One fresh legacy mutations JSONL")
    parser.add_argument("--events", type=Path, help="Default: <results>.execution.jsonl")
    parser.add_argument("--out", type=Path, help="Optional JSON summary location")
    args = parser.parse_args(argv)
    event_path = args.events or Path(str(args.results) + ".execution.jsonl")
    report = summarize(read_jsonl(event_path), read_jsonl(args.results))
    print(json.dumps(report, indent=2))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 1 if report["accounting_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
