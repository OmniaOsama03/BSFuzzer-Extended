#!/usr/bin/env python3
"""Audit parsable positive evidence in recorded SemFuzz JSONL.

Not a Bluetooth correctness judgment. No LLM or hardware connection is made.
Usage: PYTHONPATH=srcs python scripts/oracle_evidence_audit.py result/.../semfuzz_hardware_baseline.jsonl
"""
import argparse
import collections
import json
import os

from Oracle.adapters.semfuzz import normalize_semfuzz_line, TraceError
from Oracle.schema import validate_trace


def audit(path):
    counts = collections.Counter()
    names = collections.Counter()
    reasons = collections.Counter()
    with open(path, encoding='utf-8') as fh:
        for i, line in enumerate(fh, 1):
            if not line.strip():
                continue
            counts['records'] += 1
            try:
                trace = normalize_semfuzz_line(line, os.path.basename(path), i)
                errors = validate_trace(trace)
                if errors:
                    counts['invalid'] += 1
                    continue
            except (TraceError, ValueError):
                counts['invalid'] += 1
                continue
            added = False
            for step in trace['steps']:
                for entry in step.get('received_details', []):
                    counts['packet_detail'] += 1
                    names[entry['packet']] += 1
                    added = True
                    if entry['packet'] == 'pairing_failed_pkt' and 'reason' in entry['fields']:
                        reasons[entry['fields']['reason']] += 1
            if added:
                counts['enriched_records'] += 1
    print('Recorded trace evidence audit (NOT compliance verdicts)')
    print('Records:', counts['records'])
    print('Invalid records:', counts['invalid'])
    print('Records with corroborated response fields:', counts['enriched_records'])
    print('Parsed response entries:', counts['packet_detail'])
    print('Responses with fields:', dict(sorted(names.items())))
    print('Observed SMP Pairing Failed reason values (decimal):', dict(sorted(reasons.items())))
    print('NOTE: absence of a packet/field remains unknown in incomplete traces.')
    return counts


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('jsonl', help='SemFuzz JSONL file')
    args = ap.parse_args()
    audit(args.jsonl)


if __name__ == '__main__':
    main()
