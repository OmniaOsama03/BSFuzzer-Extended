#!/usr/bin/env python3
"""Read-only semantic inventory of original 350 SC state sequences.

Never rewrites, schedules, authorizes, or transmits any state sequence.
The old seeds are sequences from a fresh connection, NOT positions in a
20-round Passkey Entry trace; future execution needs a reviewed policy.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import plan_stage33_mutations as planner
import review_stage33_execution as reviewer

ENCRYPTION_TOKENS = {
    'll_enc_req_pkt', 'll_enc_rsp_pkt', 'll_start_enc_req_pkt',
    'll_start_enc_rsp_pkt', 'll_pause_enc_req_pkt', 'll_pause_enc_rsp_pkt',
}


def classify(row):
    if not isinstance(row, dict) or not isinstance(row.get('path'), str):
        return 'malformed_review_required'
    tokens = row['path'].split(',')
    if not tokens or any(not t or not (t.startswith('ll_') or t.startswith('smp_'))
                         for t in tokens):
        return 'malformed_review_required'
    if any(t.startswith('smp_') for t in tokens):
        return 'has_smp_requires_passkey_semantic_mapping'
    if any(t in ENCRYPTION_TOKENS for t in tokens):
        return 'll_only_encryption_sequence_requires_security_preconditions'
    return 'll_only_candidate_requires_explicit_execution_policy'


def inventory(plan_dir):
    verified = reviewer.inspect(plan_dir)
    config = json.loads(planner.CONFIG.read_text())
    seed_file = planner.resolve_config_path(
        config['semfuzz']['state_seed_file_path'], config['llm']['model_provider'])
    originals = json.loads(seed_file.read_text())
    rows = verified['state_rows']
    if not isinstance(originals, list) or len(originals) != len(rows):
        raise ValueError('State dataset differs from reviewed planner count')
    counts = Counter()
    cases = []
    for index, (original, plan) in enumerate(zip(originals, rows), start=1):
        if (plan.get('state_seed_index_1_based') != index or
                plan.get('execution_authorized') is not False or
                plan.get('path_unmodified') != original.get('path') or
                plan.get('packet_name_unmodified') != original.get('packet_name')):
            raise ValueError(f'State seed {index}: verified planner disagrees with original')
        label = classify(original)
        counts[label] += 1
        cases.append({'state_seed_index_1_based':index,
                      'original_unmodified':original,
                      'original_path_sha256':hashlib.sha256(
                          original.get('path', '').encode()).hexdigest(),
                      'classification_for_review_only':label,
                      'execution_authorized':False,
                      'radio_tested':False,
                      'automatic_passkey_round_mapping':False,
                      'unmodified_suffix_automatically_appended':False})
    return {'schema_version':1, 'kind':'state_seed_semantic_inventory_only',
            'state_seed_sha256':planner.digest(seed_file),
            'source_plan':str(verified['plan_dir']),
            'source_plan_sha256':planner.digest(Path(plan_dir)/'summary.json'),
            'total':len(cases), 'counts':dict(sorted(counts.items())),
            'execution_authorized':0,
            'note':('No state seed has been assigned a Passkey round. Original SC '
                    'state seed paths are not assumed to be legal or useful '
                    'Passkey prefixes; no payloads are rewritten.'),
            'cases':cases}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan-dir', type=Path, required=True)
    parser.add_argument('--write-out', type=Path,
                        help='Optional JSON file outside repository; no BLE ever')
    args=parser.parse_args(argv)
    try:
        data=inventory(args.plan_dir)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    print('STATE SEED READ-ONLY INVENTORY')
    print('Total:',data['total'])
    for k,v in data['counts'].items():
        print(k+':',v)
    print('Authorized execution:',data['execution_authorized'])
    if args.write_out:
        out=args.write_out.expanduser().resolve()
        allowed=(Path.home()/'bsfuzzer_verification').resolve()
        if allowed != out.parent and allowed not in out.parents:
            parser.error('--write-out must be under ~/bsfuzzer_verification')
        if out.exists():
            parser.error('Output exists; refusing to overwrite')
        out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        out.write_text(json.dumps({**data,'generated_utc':datetime.now(timezone.utc).isoformat()},
                                  indent=2)+'\n')
        out.chmod(0o600)
        print('REPORT=' + str(out))
    print('No state-sequence hardware execution performed or enabled.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
