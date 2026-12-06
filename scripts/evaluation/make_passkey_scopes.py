#!/usr/bin/env python3
"""Write the scope file for the Passkey Entry field evaluation (Dec 6 folder).

Includes every executed Passkey Entry field case; every other case is excluded.
Rules per mutated packet/field are fixed in OBJECTIVES (reviewed by Omnia and Salwa).
Evidence class is 'asymmetric': the oracle reads the Passkey campaign evidence;
the LLM validator has no input format for these traces.
Reads <prepare>; writes <out>/scopes_reviewed.jsonl (new folder). Changes nothing else.
"""
import argparse, json
from pathlib import Path

REVIEWER = 'Omnia and Salwa'
OBJECTIVES = {
    ('pairing_random_pkt', 'random'): ('PK-RANDOM', 'Responder handling of a mutated Pairing Random during Passkey Entry', ['RULE-R1-013', 'RULE-R1-097']),
    ('pairing_confirm_pkt', 'confirm'): ('PK-CONFIRM', 'Responder handling of a mutated Pairing Confirm during Passkey Entry', ['RULE-R1-005']),
    ('pairing_dhkey_check_pkt', 'dhkey_check'): ('PK-DHKEY', 'Responder handling of a mutated DHKey Check after Passkey Entry', ['RULE-R1-013', 'RULE-R1-032']),
    ('pairing_public_key_pkt', 'key_y'): ('PK-PUBKEY', 'Responder handling of an invalid Public Key before Passkey Entry', ['RULE-R1-020']),
    ('pairing_request_pkt', 'iocap'): ('PK-PREQ-IOCAP', 'Responder handling of the IO Capability value in a mutated Pairing Request (Passkey firmware)', ['RULE-R1-020']),
    ('pairing_request_pkt', 'oob'): ('PK-PREQ-OOB', 'Responder handling of the OOB Data Flag in a mutated Pairing Request (Passkey firmware)', ['RULE-R1-017', 'RULE-R1-020']),
    ('pairing_request_pkt', 'max_key_size'): ('PK-PREQ-MAXKEY', 'Responder handling of the Maximum Encryption Key Size in a mutated Pairing Request (Passkey firmware)', ['RULE-R1-020']),
    ('pairing_request_pkt', 'initiator_key_distribution'): ('PK-PREQ-INITKEYS', 'Responder handling of the Initiator Key Distribution in a mutated Pairing Request (Passkey firmware)', ['RULE-R1-048']),
    ('pairing_request_pkt', 'responder_key_distribution'): ('PK-PREQ-RESPKEYS', 'Responder handling of the Responder Key Distribution in a mutated Pairing Request (Passkey firmware)', ['RULE-R1-049']),
}

def rows(p):
    with open(p) as f: return [json.loads(l) for l in f if l.strip()]

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument('--prepare', type=Path, required=True)
ap.add_argument('--out', type=Path, required=True)
a = ap.parse_args()
inv = {r['case_id']: r for r in rows(a.prepare / 'inventory.jsonl')}
out, n = [], 0
for row in rows(a.prepare / 'scope_template.jsonl'):
    i = inv[row['case_id']]; m = i.get('mutation') or {}
    if row['case_id'].startswith('pk-') and i['branch'] == 'field':
        key = (m.get('packet'), m.get('field'))
        if key not in OBJECTIVES: raise SystemExit(f'STOP: unmapped Passkey field case {row["case_id"]}: {key}')
        oid, objective, rules = OBJECTIVES[key]
        row.update(decision='include', objective_id=oid, objective=objective, rule_ids=rules, evidence_class='asymmetric',
                   reviewer=REVIEWER, rationale=f"Passkey Entry field case; the listed rules govern the responder's handling of the mutated {m['packet'].replace('_pkt','').replace('_',' ')} field '{m['field']}'.")
        n += 1
    else:
        row.update(decision='exclude', objective_id='', objective='', rule_ids=[], evidence_class='unverified',
                   reviewer=REVIEWER, rationale='Not in the Passkey Entry field evaluation set.')
    out.append(row)
a.out.mkdir(parents=True, exist_ok=False)
with open(a.out / 'scopes_reviewed.jsonl', 'x') as f:
    for r in out: f.write(json.dumps(r) + '\n')
print(f'PASSKEY SCOPES PASS: {n} included, {len(out) - n} excluded, 0 pending')
