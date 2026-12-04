"""Ten bounded extraction attempts; no approval, BLE, or evaluation. Run from repo root."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'srcs'))
from RuleProposal import propose as P
from RuleProposal.llm import default_model

# Design targets, not verified normative rules. Repeated references are intentional.
TARGETS = (
    ('P01', 'Vol 3 Part H §3.5.2', 'Responder advertised maximum encryption key size'),
    ('P02', 'Vol 3 Part H §2.3.4', 'Insufficient negotiated encryption key size and required error'),
    ('P03', 'Vol 3 Part H §3.5.1 and §3.5.2', 'Secure Connections negotiation when both support it'),
    ('P04', 'Vol 3 Part H §2.3.5.6.1', 'Responder public key exchange order'),
    ('P05', 'Vol 3 Part H §2.3.5.6.3', 'Passkey Confirm order within a logical round'),
    ('P06', 'Vol 3 Part H §2.3.5.6.3 and §3.5.4', 'Passkey Random order within a logical round'),
    ('P07', 'Vol 3 Part H §2.3.5.6.3', 'Successful six-digit Passkey progression after twenty rounds'),
    ('P08', 'Vol 3 Part H §2.3.5.6.3 and §3.5.5', 'Independently established Confirm mismatch and abort'),
    ('P09', 'Vol 3 Part H §3.5.5', 'Pairing Failed and subsequent procedure restart'),
    ('P10', 'Vol 6 Part B §5.1.3.1', 'Initial encryption start when Host cannot provide LTK'),
)


def signature(rule):
    """Exact executable duplicate only; not semantic equivalence."""
    data = {k: rule.get(k) for k in ('preconditions', 'required_events', 'verdict_conditions', 'observation_requirements')}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def run(out, generate=False, model=None, llm=None):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    for sub in ('proposed', 'approved'):
        (out / sub).mkdir()
    model = model or default_model()
    # Resolve every target before any paid call.
    preflight = []
    for ident, ref, focus in TARGETS:
        result = P.propose(ref, model=model, dry_run=True, focus=focus, rules_dir=str(out))
        preflight.append(dict(result, pilot_id=ident))
    (out / 'preflight.json').write_text(json.dumps(preflight, indent=2), encoding='utf-8')
    if any(r['outcome'] != 'dry_run' for r in preflight):
        raise ValueError('clause preflight failed; see preflight.json; no API calls made')
    results = []
    seen = {}
    if generate:
        for ident, ref, focus in TARGETS:
            kwargs = {} if llm is None else {'llm': llm}
            result = P.propose(ref, model=model, focus=focus, rules_dir=str(out), **kwargs)
            result['pilot_id'] = ident
            if result['outcome'] == 'proposed':
                rule = json.loads((out / 'proposed' / (result['rule_id'] + '.json')).read_text())
                sig = signature(rule)
                if sig in seen:
                    result['exact_duplicate_of'] = seen[sig]
                else:
                    seen[sig] = ident
            results.append(result)
            # Persist progress after every attempt, including rejected/no_rule/error.
            (out / 'attempts.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
            print(ident, result['outcome'], result.get('rule_id', ''), flush=True)
            if result['outcome'] == 'error':
                break
    summary = {'targets': len(TARGETS), 'mode': 'generate' if generate else 'dry_run',
               'attempted': len(results), 'outcomes': dict(collections.Counter(r['outcome'] for r in results)),
               'exact_duplicates': sum('exact_duplicate_of' in r for r in results),
               'approved': 0, 'semantic_accuracy_verified': False, 'model': model}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--model')
    parser.add_argument('--generate', action='store_true', help='explicit opt-in to up to ten paid calls')
    args = parser.parse_args()
    try:
        summary = run(args.out, args.generate, args.model)
    except (OSError, ValueError) as exc:
        print('STOP:', exc)
        return 2
    print(json.dumps(summary, indent=2))
    if args.generate and (summary['attempted'] != 10 or summary['outcomes'].get('error')):
        print('STOP: incomplete pilot; inspect saved attempts')
        return 2
    print('GATE: PILOT ARTIFACTS SAVED / NO HUMAN APPROVAL OR ACCURACY CLAIM')
    return 0


if __name__ == '__main__':
    sys.exit(main())
