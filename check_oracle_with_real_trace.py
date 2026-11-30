#!/usr/bin/env python3
"""SMOKE TEST ONLY: test the deterministic engine with a real SemFuzz trace.

This creates an in-memory TEST FIXTURE, not a Bluetooth-specification rule.
It does not change or approve anything in rules/approved/, and makes no LLM calls.

Usage from BSFuzzer-Agentic repository root:
  python check_oracle_with_real_trace.py result/log_file/Esp32/semfuzz_hardware_baseline.jsonl
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'srcs'))
from Oracle.adapters import normalize_semfuzz_line, TraceError
from Oracle.evaluator import evaluate
from Oracle.rules import check_rule


def find_record(path):
    """Prefer a recent, field-mutated, recorded trace with an actual response."""
    candidates = []
    with path.open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                trace = normalize_semfuzz_line(line, path.name, number)
            except (ValueError, TraceError):
                continue
            mutation = trace.get('mutation') or {}
            index = mutation.get('step')
            if mutation.get('kind') != 'field' or not isinstance(index, int):
                continue
            received = trace['steps'][index]['received']
            if not received:
                continue
            recent = str(record.get('time', '')).startswith('2026-11-24')
            preference = ('security_request_pkt' in received)
            candidates.append(((recent, preference), number, trace, received[0]))
    if not candidates:
        raise SystemExit('No suitable recorded field-mutation trace with an observed response found. No rule was applied.')
    _, number, trace, response_name = max(candidates, key=lambda x: x[0])
    return number, trace, response_name


def diagnostic_rule(trace, observed, alternative):
    mutation = trace['mutation']
    return {
        'rule_format': '0.1',
        'rule_id': 'RULE-TEST-999',
        'requirement_id': 'TEST-ONLY-NOT-A-BLUETOOTH-REQUIREMENT',
        'title': 'In-memory observation matching smoke test',
        'description': 'Verifies engine matching against a recorded response. NOT Bluetooth conformance.',
        'spec': {
            'version': 'NOT-A-SPEC-RULE',
            'volume_part': 'NOT-A-SPEC-RULE',
            'clause': 'TEST',
            'text': 'This diagnostic fixture intentionally asserts an observed event; it is not derived from any specification.',
            'source': 'IN-MEMORY-TEST-ONLY',
        },
        'preconditions': [{'mutation': {'kind': 'field', 'packet': mutation['packet']}}],
        'required_events': [],
        'observation_requirements': [],
        'verdict_conditions': {
            'pass': {'received': {'packet': observed, 'at': 'mutated_step'}},
            'fail': {'received': {'packet': alternative, 'at': 'mutated_step'}},
        },
        'status': 'approved',  # In-memory fixture mimics loader-approved status ONLY for software testing.
        'review': {'history': [{'decision': 'approved', 'by': 'TEST-FIXTURE-NOT-HUMAN-APPROVAL', 'on': '2026-11-24'}]},
        'provenance': {'generated_by': 'TEST-FIXTURE-NO-LLM'},
    }


def main():
    input_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('result/log_file/Esp32/semfuzz_hardware_baseline.jsonl')
    if not input_path.exists():
        raise SystemExit(f'Input file not found: {input_path}')
    number, actual, observed = find_record(input_path)
    alternatives = ['pairing_failed_pkt', 'security_request_pkt', 'pairing_response_pkt']
    alternative = next(name for name in alternatives if name != observed)
    rule = diagnostic_rule(actual, observed, alternative)
    problems = check_rule(rule)
    if problems:
        raise SystemExit('Test fixture rejected by oracle schema: ' + '; '.join(problems))
    actual_report = evaluate(actual, [rule], evidence_type='recorded')
    altered = copy.deepcopy(actual)
    altered['steps'][altered['mutation']['step']]['received'] = [alternative]
    altered['steps'][altered['mutation']['step']].pop('received_details', None)
    negative_report = evaluate(altered, [rule], evidence_type='synthetic')
    missing = copy.deepcopy(actual)
    missing['steps'][missing['mutation']['step']]['received'] = []
    missing['steps'][missing['mutation']['step']].pop('received_details', None)
    unknown_report = evaluate(missing, [rule], evidence_type='synthetic')
    print('TEST ONLY: not a specification-compliance evaluation; no project files changed.')
    print(f'Source: {input_path.name}, line {number}')
    print(f'Actual mutation: {actual["mutation"]["raw"]}')
    print(f'Actual observed response at mutated step: {observed}')
    print('Recorded hardware trace verdict: ', actual_report['verdict'])
    print('Altered trace (synthetic, different response) verdict: ', negative_report['verdict'])
    print('Altered trace (synthetic, response absent) verdict: ', unknown_report['verdict'])
    print('Errors: ', [r['errors'] for r in [actual_report, negative_report, unknown_report]])
    ok = [actual_report['verdict'], negative_report['verdict'], unknown_report['verdict']] == ['PASS', 'FAIL', 'INCONCLUSIVE']
    ok = ok and not any(r['errors'] for r in [actual_report, negative_report, unknown_report])
    print('ORACLE SMOKE TEST:', 'PASS' if ok else 'FAILED')
    if not ok:
        sys.exit(1)
    print('Meaning: adapter + rule evaluator correctly distinguished these three TEST cases.')
    print('This is NOT yet a verified Bluetooth rule or an accuracy measurement.')


if __name__ == '__main__':
    main()
