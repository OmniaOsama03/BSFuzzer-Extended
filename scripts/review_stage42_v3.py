"""Focused ten-target development pilot with diagram context and scoped contracts."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from scripts.review_stage42_pilot import TARGETS
from RuleProposal.focused_v3 import prepare, attempt
from RuleProposal.llm import default_model, openai_chat


def run(out, generate=False, model=None, llm=None):
    out = Path(out)
    model = model or default_model()
    jobs = [prepare(*target) for target in TARGETS]
    out.mkdir(parents=True, exist_ok=False)
    for sub in ('proposed', 'approved'):
        (out / sub).mkdir()
    def save(name, data):
        (out / name).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding='utf-8')
    save('preflight.json', jobs)
    results = []
    if generate:
        for job in jobs:
            row = attempt(job, model, llm or openai_chat, out)
            results.append(row)
            save('attempts.json', results)
            print(row['pilot_id'], row['outcome'], row.get('gate', ''), flush=True)
            if row.get('errors'):
                print('  ', '; '.join(row['errors']), flush=True)
            if row['outcome'] == 'error':
                break
    summary = {'targets': len(jobs), 'mode': 'generate' if generate else 'dry_run',
               'attempted': len(results), 'calls_attempted': sum(r['calls_attempted'] for r in results),
               'outcomes': dict(Counter(r['outcome'] for r in results)),
               'scoped_contracts': sum(j['contract_available'] for j in jobs),
               'without_contract': sum(not j['contract_available'] for j in jobs),
               'logical_evidence_not_established': 4,
               'approved': 0, 'semantic_accuracy_verified': False,
               'campaign_evaluation_ready': False, 'model': model}
    save('summary.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--model', default='gpt-4o-mini')
    parser.add_argument('--generate', action='store_true', help='authorize up to 15 paid requests')
    args = parser.parse_args()
    try:
        result = run(args.out, args.generate, args.model)
    except (OSError, ValueError, LookupError) as exc:
        print('STOP:', exc)
        return 2
    print(json.dumps(result, indent=2))
    if args.generate and (result['attempted'] != len(TARGETS) or result['outcomes'].get('error')):
        print('STOP: incomplete pilot; inspect saved attempts')
        return 2
    print('GATE: SCOPED PILOT SAVED / DEVELOPMENT ONLY / NO APPROVAL')
    return 0


if __name__ == '__main__':
    sys.exit(main())
