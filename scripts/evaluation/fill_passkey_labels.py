#!/usr/bin/env python3
"""Fill the Passkey labels template with the reviewed ground truth (reviewer: Omnia and Salwa).

Reads the template made by your 'labels' command and passkey_label_drafts.json; writes labels.jsonl
next to the template. Only the 55 included Passkey field cases are filled; all others stay UNRESOLVED.
"""
import argparse, json
from pathlib import Path
ap = argparse.ArgumentParser(); ap.add_argument('--template', type=Path, required=True); ap.add_argument('--drafts', type=Path, required=True)
a = ap.parse_args()
drafts = json.load(open(a.drafts))
rows = [json.loads(l) for l in open(a.template) if l.strip()]
hit = 0
for r in rows:
    d = drafts.get(r['case_id'])
    if d:
        r.update(label=d['label'], reviewer='Omnia and Salwa', spec_reference=d['spec_reference'], rationale=d['rationale'],
                 tester_input_validity=d['tester_input_validity'], confirmed_fault_id=None); hit += 1
if hit != len(drafts): raise SystemExit(f'STOP: matched {hit} of {len(drafts)} drafted cases')
out = a.template.parent / 'labels.jsonl'
with open(out, 'x') as f:
    for r in rows: f.write(json.dumps(r) + '\n')
print(f'PASSKEY LABELS PASS: {hit} labelled, {len(rows) - hit} left UNRESOLVED -> {out}')
