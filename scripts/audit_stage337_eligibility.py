#!/usr/bin/env python3
"""Read-only inventory of ALL 350 original state seeds and Stage337 eligibility.

A supported early-state seed is NOT authenticated Passkey-state coverage.
No state sequence is modified, rescheduled, or silently removed. No BLE I/O.
"""
from __future__ import annotations
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
import plan_stage33_mutations as planner
import review_stage33_execution as reviewer
from srcs.Send_Packet.passkey_state_probe import validate_path, StateProbeError


def audit(plan_dir):
    reviewed=reviewer.inspect(Path(plan_dir))
    cfg=json.loads(planner.CONFIG.read_text())
    source=planner.resolve_config_path(cfg['semfuzz']['state_seed_file_path'],
                                       cfg['llm']['model_provider'])
    seeds=json.loads(source.read_text())
    if len(seeds)!=len(reviewed['state_rows']):
        raise ValueError('original state source changed since inventory')
    rows=[]
    for index,original in enumerate(seeds,1):
        stored=reviewed['state_rows'][index-1]
        if (stored['state_seed_index_1_based']!=index or
                stored['path_unmodified']!=original['path'] or
                stored['packet_name_unmodified']!=original['packet_name']):
            raise ValueError('original state entry differs from reviewed Stage3.3.1 plan')
        try:
            tokens=validate_path(original['path'])
            readiness='ELIGIBLE_FRESH_LINK_ONLY'
            reason=None
        except StateProbeError as exc:
            tokens=original['path'].split(',')
            readiness='BLOCKED_NO_STATE_REINTERPRETATION'
            reason=exc.reason
        rows.append({'state_seed_index_1_based':index,'original_seed':original,
                     'original_tokens':list(tokens),'readiness':readiness,
                     'blocked_reason':reason})
    counts=Counter(row['readiness'] for row in rows)
    reasons=Counter(row['blocked_reason'] for row in rows if row['blocked_reason'])
    return {'schema_version':1,'kind':'stage337_original_state_eligibility_readonly',
            'source_seed_file':str(source),'source_seed_sha256':planner.digest(source),
            'source_stage331_summary_sha256':planner.digest(Path(plan_dir)/'summary.json'),
            'all_original_seeds':len(rows),'eligible_fresh_link_only':counts['ELIGIBLE_FRESH_LINK_ONLY'],
            'blocked_no_state_reinterpretation':counts['BLOCKED_NO_STATE_REINTERPRETATION'],
            'blocked_reasons':dict(sorted(reasons.items())),
            'important_limit':'NOT authenticated Passkey state coverage; no RF or device verdict',
            'individual_seeds':rows}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan-dir',type=Path,required=True)
    parser.add_argument('--out',type=Path,help='Optional report path outside repository')
    args=parser.parse_args(argv)
    try:
        report=audit(args.plan_dir)
        if args.out:
            path=args.out.expanduser().resolve()
            if ROOT.resolve()==path or ROOT.resolve() in path.parents:
                raise ValueError('report must be outside Git repository')
            if path.exists():
                raise ValueError('report already exists; refuse overwrite')
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(json.dumps(report,indent=2)+'\n')
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('GATE: STOP: '+str(exc))
        return 2
    print('STAGE 3.3.7 ORIGINAL STATE SEED ELIGIBILITY (READ-ONLY)')
    for name in ('all_original_seeds','eligible_fresh_link_only','blocked_no_state_reinterpretation'):
        print(f'{name}: {report[name]}')
    print('Blocked reasons: '+json.dumps(report['blocked_reasons'],sort_keys=True))
    if args.out:print('REPORT='+str(path))
    print('NO BLE; no automated insertion into authenticated Passkey states.')
    return 0

if __name__=='__main__':sys.exit(main())
