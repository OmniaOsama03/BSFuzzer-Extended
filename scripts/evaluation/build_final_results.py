#!/usr/bin/env python3
"""Build the single final results folder for the repository.

Reads (never modifies) the two working folders and writes ONE folder, by default
<repo>/results/, containing:
  summary/   summary_table.csv + summary.md (coverage and accuracy, all four configurations)
             campaigns.csv (the 20 reported campaigns) and accuracy_cases.csv (all labelled cases)
  figures/   coverage and validator figures for the reported campaigns
  runs/      the 20 reported campaigns, one per configuration and seed
  evaluation/ scopes, ground truth, predictions and scores behind the accuracy numbers
  operator_notes.txt
Reported configurations: Direct LLM + JW and Template + JW (Dec 5 folder),
BSFuzzer + JW and BSFuzzer + Passkey Entry (Dec 6 folder).
Stops before copying if any file is over 95 MB (GitHub limit) or the output exists.
"""
import argparse, csv, json, shutil, statistics as st
from collections import Counter
from pathlib import Path

SEEDS = (72311, 72322, 72333, 72344, 72355)
KEPT = {'direct_llm_justworks': 'first', 'template_justworks': 'first',
        'bsfuzzer_justworks': 'second', 'bsfuzzer_passkey': 'second'}
NAMES = {'bsfuzzer_justworks': 'BSFuzzer + Just Works', 'direct_llm_justworks': 'Direct LLM + Just Works',
         'template_justworks': 'Template + Just Works', 'bsfuzzer_passkey': 'BSFuzzer + Passkey Entry'}
ORDER = ['bsfuzzer_justworks', 'direct_llm_justworks', 'template_justworks', 'bsfuzzer_passkey']
LIMIT = 95 * 1024 * 1024


def rows(p):
    with open(p) as f: return [json.loads(l) for l in f if l.strip()]


def config_of(case_id):
    if case_id.startswith('pk-'): return 'bsfuzzer_passkey'
    return case_id.split(':')[0].rsplit('-', 1)[-1] + '_justworks'


def stats(cases, key):
    n = len(cases); definitive = [c for c in cases if c[key] in ('PASS', 'FAIL')]
    correct = sum(c[key] == c['label'] for c in definitive)
    fp = sum(c['label'] == 'PASS' and c[key] == 'FAIL' for c in cases)
    missed = sum(c['label'] == 'FAIL' and c[key] == 'PASS' for c in cases)
    r = lambda a, b: round(a / b, 3) if b else None
    return dict(n=n, definitive=len(definitive), correct=correct, false_alarms=fp, missed_violations=missed,
                coverage=r(len(definitive), n), strict_accuracy=r(correct, n), accuracy_when_definitive=r(correct, len(definitive)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--first', type=Path, required=True, help='Dec 5 working folder')
    ap.add_argument('--second', type=Path, required=True, help='Dec 6 working folder')
    ap.add_argument('--repo', type=Path, required=True)
    a = ap.parse_args()
    src = {'first': a.first.expanduser(), 'second': a.second.expanduser()}
    out = a.repo.expanduser() / 'results'
    if out.exists(): raise SystemExit(f'STOP: {out} already exists; nothing was changed')

    # ---- what gets copied (checked before anything is written)
    copies = []
    for cfg, side in KEPT.items():
        for seed in SEEDS:
            slot = f'{cfg}_{seed}'; d = src[side] / 'experiment' / 'runs' / slot
            if not d.is_dir(): raise SystemExit(f'STOP: missing campaign {d}')
            copies.append((d, out / 'runs' / slot))
            launch = d.parent / f'{slot}.launch.json'
            if launch.is_file(): copies.append((launch, out / 'runs' / f'{slot}.launch.json'))
    ev = [('first', 'evaluation_sample', 'just_works_sample_direct_llm_template'),
          ('second', 'evaluation_sample', 'just_works_sample_bsfuzzer'),
          ('second', 'evaluation_passkey', 'passkey_entry_field_cases')]
    for side, name, dest in ev:
        copies.append((src[side] / name, out / 'evaluation' / dest))
    copies += [(src['first'] / 'experiment/validation/sample_eval', out / 'evaluation/just_works_sample_direct_llm_template/predictions'),
               (src['second'] / 'experiment/validation/sample_eval', out / 'evaluation/just_works_sample_bsfuzzer/predictions')]
    import gzip, zlib
    big, total, squeeze = [], 0, []
    for s, _ in copies:
        files = [s] if s.is_file() else [f for f in s.rglob('*') if f.is_file()]
        for f in files:
            size = f.stat().st_size; total += size
            if size > LIMIT:
                if f.suffix in ('.jsonl', '.json', '.log', '.csv'):  # stored gzip-compressed, content unchanged
                    est = len(zlib.compress(f.read_bytes(), 6))
                    if est <= LIMIT: squeeze.append(f); continue
                big.append((f, size))
    import re
    keypat = re.compile(rb'sk-[A-Za-z0-9_-]{20,}')
    for s, _ in copies:
        for f in ([s] if s.is_file() else [x for x in s.rglob('*') if x.is_file()]):
            if f.stat().st_size < 200 * 1024 * 1024 and keypat.search(f.read_bytes()):
                raise SystemExit(f'STOP: something that looks like an API key is in {f}; nothing was copied')
    if big:
        for f, size in big: print(f'TOO BIG FOR GITHUB: {f} ({size / 1e6:.1f} MB)')
        raise SystemExit('STOP: nothing was copied')

    # ---- coverage from the reported campaigns
    camp = []
    for side in ('first', 'second'):
        with open(src[side] / 'collection/campaigns.csv') as f:
            camp += [r for r in csv.DictReader(f) if KEPT.get(r['configuration']) == side]
    native = {}
    with open(src['second'] / 'collection/native_passkey_diagnostic.csv') as f:
        for r in csv.DictReader(f):
            if r['configuration'] == 'bsfuzzer_passkey': native[r['seed']] = r
    # ---- accuracy from the labelled cases
    joined = []
    for side, folder in (('first', 'evaluation_sample/score'), ('second', 'evaluation_sample/score'), ('second', 'evaluation_passkey/score')):
        for r in rows(src[side] / folder / 'joined.jsonl'):
            if r['eligible'] and r['label'] in ('PASS', 'FAIL'):
                r['reported_configuration'] = config_of(r['case_id']); joined.append(r)
    if Counter(r['reported_configuration'] for r in joined) != Counter({'bsfuzzer_justworks': 25, 'direct_llm_justworks': 24, 'template_justworks': 25, 'bsfuzzer_passkey': 55}):
        raise SystemExit('STOP: unexpected labelled-case counts ' + str(Counter(r['reported_configuration'] for r in joined)))

    table = []
    for cfg in ORDER:
        c = [r for r in camp if r['configuration'] == cfg]
        cases = [r for r in joined if r['reported_configuration'] == cfg]
        row = {'configuration': NAMES[cfg], 'campaigns': len(c),
               'completed_cases': sum(int(r['completed']) for r in c), 'scheduled_cases': sum(int(r['scheduled']) for r in c),
               'common_state_coverage_mean': round(st.mean(float(r['common_state_lower_bound']) for r in c), 3),
               'common_states_reached_per_seed': ' '.join(r['observed_state_count'] for r in sorted(c, key=lambda r: r['seed']))}
        if cfg == 'bsfuzzer_passkey':
            row['passkey_states_per_seed'] = ' '.join(native[str(s)]['covered_states'] for s in SEEDS)
            row['passkey_transitions_per_seed'] = ' '.join(native[str(s)]['covered_transitions'] for s in SEEDS)
            row['passkey_state_fraction_mean'] = round(st.mean(float(native[str(s)]['state_fraction']) for s in SEEDS), 3)
            row['passkey_transition_fraction_mean'] = round(st.mean(float(native[str(s)]['transition_fraction']) for s in SEEDS), 3)
        for view, key in (('oracle', 'oracle_verdict'), ('llm_guarded', 'llm_guarded_verdict'), ('llm_without_guard', 'llm_native_mapped_verdict')):
            if cfg == 'bsfuzzer_passkey' and view != 'oracle': continue  # the LLM validator cannot read Passkey traces
            for k, v in stats(cases, key).items(): row[f'{view}_{k}'] = v
        table.append(row)
    pooled_jw = [r for r in joined if r['reported_configuration'] != 'bsfuzzer_passkey']
    pooled = {'configuration': 'All Just Works (pooled)'}
    for view, key in (('oracle', 'oracle_verdict'), ('llm_guarded', 'llm_guarded_verdict'), ('llm_without_guard', 'llm_native_mapped_verdict')):
        for k, v in stats(pooled_jw, key).items(): pooled[f'{view}_{k}'] = v
    table.append(pooled)

    # ---- write (only now)
    skip = set(squeeze)
    for s, d in copies:
        d.parent.mkdir(parents=True, exist_ok=True)
        drop = ('figures', 'score_incomplete_crash') if 'evaluation' in d.parts else ()  # per-folder figures include replaced runs
        if s.is_dir(): shutil.copytree(s, d, ignore=lambda folder, names: [n for n in names if Path(folder) / n in skip or (Path(folder) == s and n in drop)])
        else: shutil.copy2(s, d)
        for f in squeeze:
            if s.is_dir() and s in f.parents:
                target = d / f.relative_to(s)
                with open(f, 'rb') as i, gzip.open(str(target) + '.gz', 'wb', compresslevel=6) as o: shutil.copyfileobj(i, o)
                print(f'COMPRESSED (over 95 MB): {target.name} -> {target.name}.gz')
    (out / '.gitignore').write_text('# The repository ignores *.log; campaign logs are part of the reported results.\n!*.log\n')
    (out / 'summary').mkdir(parents=True)
    fields = []
    for r in table:
        fields += [k for k in r if k not in fields]
    with open(out / 'summary/summary_table.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(table)
    with open(out / 'summary/campaigns.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(camp[0])); w.writeheader(); w.writerows(sorted(camp, key=lambda r: (ORDER.index(r['configuration']), r['seed'])))
    keep = ['reported_configuration', 'seed', 'case_id', 'objective_id', 'label', 'tester_input_validity',
            'oracle_verdict', 'llm_guarded_verdict', 'llm_native_mapped_verdict']
    with open(out / 'summary/accuracy_cases.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=keep, extrasaction='ignore'); w.writeheader()
        w.writerows(sorted(joined, key=lambda r: (ORDER.index(r['reported_configuration']), r['case_id'])))
    notes = [src[s] / 'operator_notes.txt' for s in ('first', 'second') if (src[s] / 'operator_notes.txt').is_file()]
    (out / 'operator_notes.txt').write_text(''.join(p.read_text() for p in notes))

    # ---- summary.md
    def pct(x): return '' if x is None else f'{100 * x:.0f}%'
    md = ['# Results summary', '', '## Coverage (all executed cases of the 20 reported campaigns)', '',
          '| Configuration | Completed / scheduled | Common ESP32 states (per seed) | Mean common state coverage |', '|---|---|---|---|']
    for r in table[:4]:
        md.append(f"| {r['configuration']} | {r['completed_cases']} / {r['scheduled_cases']} | {r['common_states_reached_per_seed']} of 15 | {pct(r['common_state_coverage_mean'])} |")
    p = table[3]
    md += ['', f"Passkey Entry state machine (BSFuzzer + Passkey Entry only; not comparable to Just Works): states per seed {p['passkey_states_per_seed']} of 15 "
           f"(mean {pct(p['passkey_state_fraction_mean'])}), transitions per seed {p['passkey_transitions_per_seed']} of 27 (mean {pct(p['passkey_transition_fraction_mean'])}).",
           '', '## Accuracy (labelled cases; INCONCLUSIVE means the evidence did not support a verdict)', '',
           '| Configuration | Validator | Labelled | Definitive | Correct | False alarms | Missed | Coverage | Strict accuracy | Accuracy when definitive |',
           '|---|---|---|---|---|---|---|---|---|---|']
    for r in table:
        for view, label in (('oracle', 'Deterministic oracle'), ('llm_guarded', 'LLM validator (identity guard)'), ('llm_without_guard', 'LLM validator (without guard)')):
            if f'{view}_n' not in r: continue
            md.append(f"| {r['configuration']} | {label} | {r[view + '_n']} | {r[view + '_definitive']} | {r[view + '_correct']} | {r[view + '_false_alarms']} | "
                      f"{r[view + '_missed_violations']} | {pct(r[view + '_coverage'])} | {pct(r[view + '_strict_accuracy'])} | {pct(r[view + '_accuracy_when_definitive'])} |")
    md += ['', 'The LLM validator has no input format for Passkey Entry campaign traces, so Passkey Entry accuracy is reported for the deterministic oracle only and is not directly comparable to the Just Works comparison.']
    (out / 'summary/summary.md').write_text('\n'.join(md) + '\n')

    # ---- figures
    import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
    (out / 'figures').mkdir()
    fig, ax = plt.subplots(figsize=(8, 4))
    ax.bar([NAMES[c].replace(' + ', '\n') for c in ORDER], [r['common_state_coverage_mean'] for r in table[:4]])
    ax.set_ylabel('Mean common ESP32 state coverage'); ax.set_ylim(0, 1); fig.tight_layout(); fig.savefig(out / 'figures/common_state_coverage.png', dpi=150); plt.close(fig)
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar([str(s) for s in SEEDS], [float(native[str(s)]['state_fraction']) for s in SEEDS], label='States')
    ax.plot([str(s) for s in SEEDS], [float(native[str(s)]['transition_fraction']) for s in SEEDS], 'o-', color='black', label='Transitions')
    ax.set_xlabel('Seed'); ax.set_ylabel('Fraction covered'); ax.set_ylim(0, 1); ax.legend(); ax.set_title('Passkey Entry state machine coverage')
    fig.tight_layout(); fig.savefig(out / 'figures/passkey_state_machine_coverage.png', dpi=150); plt.close(fig)
    labels, groups = [], {'Correct': [], 'False alarm': [], 'Inconclusive': []}
    for r in table:
        for view, name in (('oracle', 'Oracle'), ('llm_without_guard', 'LLM (no guard)')):
            if f'{view}_n' not in r: continue
            labels.append(f"{r['configuration'].replace(' + ', chr(10)).replace(' (pooled)', chr(10) + '(pooled)')}\n{name}")
            groups['Correct'].append(r[view + '_correct']); groups['False alarm'].append(r[view + '_false_alarms'])
            groups['Inconclusive'].append(r[view + '_n'] - r[view + '_definitive'])
    fig, ax = plt.subplots(figsize=(11, 4.5)); bottom = [0] * len(labels)
    for name, vals in groups.items():
        ax.bar(labels, vals, bottom=bottom, label=name); bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_ylabel('Labelled cases'); ax.legend(); ax.tick_params(axis='x', labelsize=7); fig.tight_layout()
    fig.savefig(out / 'figures/validator_outcomes.png', dpi=150); plt.close(fig)
    print(f'RESULTS PASS: {out} ({total / 1e6:.1f} MB copied); 20 campaigns, {len(joined)} labelled cases; see summary/summary.md')


if __name__ == '__main__':
    main()
