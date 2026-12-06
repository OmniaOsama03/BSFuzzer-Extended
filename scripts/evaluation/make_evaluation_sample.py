#!/usr/bin/env python3
"""Pick the seeded accuracy sample and write the scope file for one results folder.

Population (fixed before any prediction exists, from the frozen rule set only):
  Just Works cases of the requested generator(s), with at least one suggested
  frozen rule AND an available original LLM reference rule, so both validators
  have their normal inputs.

Sample: N cases per generator, drawn with a fixed seed from that population.
Every other case is written as 'exclude' ("Not in the evaluation sample").
Sampled cases are written as 'pending'; they are reviewed (rules + objective)
before the paid validation step, which refuses pending scopes.

Reads only the prepare folder; writes two new files. Changes nothing else.
"""
import argparse
import json
import random
from collections import Counter
from pathlib import Path

REVIEWER = 'Omnia and Salwa'
EXCLUDE_REASON = 'Not in the evaluation sample.'


def generator(case_id):
    if case_id.startswith('pk-'):
        return 'passkey'
    return case_id.split(':')[0].rsplit('-', 1)[-1]


def read_rows(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--prepare', type=Path, required=True, help='the prepare folder of one results folder')
    ap.add_argument('--generators', nargs='+', required=True, choices=['bsfuzzer', 'direct_llm', 'template'])
    ap.add_argument('--per-generator', type=int, default=25)
    ap.add_argument('--seed', type=int, default=723)
    ap.add_argument('--out', type=Path, required=True, help='new folder for scopes.jsonl and sample.json')
    a = ap.parse_args()

    template = read_rows(a.prepare / 'scope_template.jsonl')
    candidates = {r['case_id']: r for r in read_rows(a.prepare / 'scope_candidates.jsonl')}
    if set(candidates) != {r['case_id'] for r in template} or len(candidates) != len(template):
        raise SystemExit('STOP: scope_template and scope_candidates disagree')

    def eligible(cid):
        c = candidates[cid]
        return (generator(cid) in a.generators and c['pairing'] == 'just_works'
                and c['candidate_rules'] and c['reference_status'] == 'available'
                and c['shared_projection_available'])

    rng = random.Random(a.seed)
    sample, population = {}, {}
    for g in a.generators:  # fixed order, sorted IDs: the draw is reproducible
        pool = sorted(cid for cid in candidates if generator(cid) == g and eligible(cid))
        if len(pool) < a.per_generator:
            raise SystemExit(f'STOP: only {len(pool)} eligible {g} cases')
        population[g] = len(pool)
        sample[g] = sorted(rng.sample(pool, a.per_generator))
    picked = {cid for ids in sample.values() for cid in ids}

    a.out.mkdir(parents=True, exist_ok=False)
    with open(a.out / 'scopes.jsonl', 'x') as f:
        for row in template:  # same order and fields as the template
            row = dict(row)
            if row['case_id'] in picked:
                row['decision'] = 'pending'
            else:
                row.update(decision='exclude', reviewer=REVIEWER, rationale=EXCLUDE_REASON)
            f.write(json.dumps(row) + '\n')
    info = {'seed': a.seed, 'per_generator': a.per_generator, 'generators': a.generators,
            'population_rule': 'Just Works; >=1 suggested frozen rule; original LLM reference available; shared projection available',
            'eligible_population': population, 'sample': sample,
            'total_cases': len(template), 'sampled': len(picked), 'excluded': len(template) - len(picked)}
    with open(a.out / 'sample.json', 'x') as f:
        json.dump(info, f, indent=2)
    branches = Counter(candidates[cid]['branch'] for cid in picked)
    print(f"SAMPLE PASS: {len(picked)} sampled ({dict(branches)}), {len(template) - len(picked)} excluded, "
          f"eligible population {population}, seed {a.seed}")


if __name__ == '__main__':
    main()
