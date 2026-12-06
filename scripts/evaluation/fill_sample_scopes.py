#!/usr/bin/env python3
"""Fill in the reviewed scope for the sampled cases (one objective per mutated field).

Every sampled case is a mutated SM_Pairing_Request field. The rule set for each
field is fixed in OBJECTIVES below (reviewed by Omnia and Salwa), so the same
field always gets the same objective and rules. Excluded cases are untouched.

Reads <sample>/scopes.jsonl and the prepare folder; writes <sample>/scopes_reviewed.jsonl.
"""
import argparse
import json
from pathlib import Path

REVIEWER = 'Omnia and Salwa'

OBJECTIVES = {
    'iocap': ('PREQ-IOCAP',
              'Responder handling of the IO Capability value in a mutated Pairing Request',
              ['RULE-R1-020', 'RULE-R1-022', 'RULE-R1-090']),
    'authentication': ('PREQ-AUTHREQ',
                       'Responder handling of the AuthReq flags in a mutated Pairing Request',
                       ['RULE-R1-003', 'RULE-R1-015', 'RULE-R1-016', 'RULE-R1-022', 'RULE-R1-074']),
    'oob': ('PREQ-OOB',
            'Responder handling of the OOB Data Flag in a mutated Pairing Request',
            ['RULE-R1-017', 'RULE-R1-020', 'RULE-R1-089']),
    'max_key_size': ('PREQ-MAXKEY',
                     'Responder handling of the Maximum Encryption Key Size in a mutated Pairing Request',
                     ['RULE-R1-002', 'RULE-R1-018', 'RULE-R1-020', 'RULE-R1-091']),
    'initiator_key_distribution': ('PREQ-INITKEYS',
                                   'Responder handling of the Initiator Key Distribution in a mutated Pairing Request',
                                   ['RULE-R1-048']),
    'responder_key_distribution': ('PREQ-RESPKEYS',
                                   'Responder handling of the Responder Key Distribution in a mutated Pairing Request',
                                   ['RULE-R1-049']),
}


def rows(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--prepare', type=Path, required=True)
    ap.add_argument('--sample', type=Path, required=True, help='folder made by make_evaluation_sample.py')
    a = ap.parse_args()
    inventory = {r['case_id']: r for r in rows(a.prepare / 'inventory.jsonl')}
    candidates = {r['case_id']: r for r in rows(a.prepare / 'scope_candidates.jsonl')}
    out, done = [], 0
    for row in rows(a.sample / 'scopes.jsonl'):
        if row['decision'] == 'pending':
            m = inventory[row['case_id']]['mutation']
            if m.get('layer') != 'SM_Pairing_Request' or m.get('field') not in OBJECTIVES:
                raise SystemExit(f"STOP: unexpected mutation for {row['case_id']}: {m}")
            oid, objective, rules = OBJECTIVES[m['field']]
            offered = {r['rule_id'] for r in candidates[row['case_id']]['candidate_rules']}
            if not set(rules) <= offered:
                raise SystemExit(f"STOP: {row['case_id']} lacks suggested rules {sorted(set(rules) - offered)}")
            row.update(decision='include', objective_id=oid, objective=objective, rule_ids=rules,
                       evidence_class='common_reviewed', reviewer=REVIEWER,
                       rationale=f"Evaluation sample case; the listed rules govern the responder's handling "
                                 f"of the mutated Pairing Request field '{m['field']}' (value {m['value']}).")
            done += 1
        out.append(row)
    if any(r['decision'] == 'pending' for r in out):
        raise SystemExit('STOP: pending scopes remain')
    with open(a.sample / 'scopes_reviewed.jsonl', 'x') as f:
        for row in out:
            f.write(json.dumps(row) + '\n')
    print(f'SCOPES PASS: {done} included, {len(out) - done} excluded, 0 pending')


if __name__ == '__main__':
    main()
