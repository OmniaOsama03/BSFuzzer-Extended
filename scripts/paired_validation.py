#!/usr/bin/env python3
"""Offline paired evaluation. Prepare scope -> independent labels -> run -> score.
No BLE traffic. Paid requests require explicit run --live and a case budget.
"""
import argparse
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'srcs'))
from Comparison.runner import prepare,prepare_labels,execute
from Comparison.metrics import score


def source_args(p):
    p.add_argument('--sources',type=Path,required=True,help='paired-sources-1 JSON')
    p.add_argument('--field-rules',type=Path,default=ROOT/'result/log_file/Esp32/answer_result1_converted.json')
    p.add_argument('--state-rules',type=Path,default=ROOT/'result/log_file/Esp32/answer_result2.json')


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('demo',help='run synthetic five-seed paired pipeline without model or hardware');a.add_argument('--out',type=Path,required=True)
    a=sub.add_parser('prepare',help='review source inventory and freeze target objective scope');source_args(a)
    a.add_argument('--out',type=Path,required=True)
    a=sub.add_parser('labels',help='create blank ground truth template before predictions');source_args(a)
    a.add_argument('--scopes',type=Path,required=True);a.add_argument('--out',type=Path,required=True)
    a=sub.add_parser('run',help='evaluate without loading ground truth');source_args(a)
    a.add_argument('--scopes',type=Path);a.add_argument('--out',type=Path,required=True)
    modes=a.add_mutually_exclusive_group(required=True)
    modes.add_argument('--live',action='store_true');modes.add_argument('--oracle-only',action='store_true')
    a.add_argument('--max-cases',type=int,help='required for live; must cover entire inventory')
    a.add_argument('--max-api-requests',type=int,help='required positive transport request budget for live runs')
    a.add_argument('--retrieval-k',type=int,default=10);a.add_argument('--max-iterations',type=int,default=3)
    a.add_argument('--agent-timeout-seconds',type=int,default=90)
    a.add_argument('--development-inventory',type=Path,action='append',default=[],help='required for held-out runs; repeat for each development inventory')
    a=sub.add_parser('score',help='join independently validated labels to saved predictions')
    a.add_argument('--run-dir',type=Path,required=True);a.add_argument('--labels',type=Path,required=True)
    a.add_argument('--llm-mappings',type=Path,help='optional independently mapped free-text judgments, blinded to ground truth')
    a.add_argument('--price-table',type=Path,help='optional frozen model rates; partial reported-token estimate only')
    a.add_argument('--out',type=Path,required=True)
    return p


def main(argv=None):
    args=parser().parse_args(argv)
    try:
        if args.command=='demo':
            import json
            from Comparison.demo import demo
            print(json.dumps(demo(args.out),indent=2,sort_keys=True))
            print('DEMO PASS: synthetic mock results only, no accuracy claim')
        elif args.command=='prepare':
            rows=prepare(args.sources,args.field_rules,args.state_rules,args.out)
            print(f'PREPARE PASS: {len(rows)} cases; no LLM calls; review scope_template.jsonl')
        elif args.command=='labels':
            prepare_labels(args.sources,args.field_rules,args.state_rules,args.scopes,args.out)
            print('LABEL TEMPLATE CREATED: independent ground truth must be completed without seeing predictions')
        elif args.command=='run':
            settings=dict(scopes_path=args.scopes, mode='live' if args.live else 'oracle_only',
                          limit=args.max_cases,k=args.retrieval_k,iterations=args.max_iterations,
                          timeout=args.agent_timeout_seconds,development_inventories=args.development_inventory)
            if args.live:
                if args.max_api_requests is None or args.max_api_requests<1:
                    raise ValueError('live run requires --max-api-requests with a positive budget')
                from BSFuzz.srcs.Bug_Verification import Validation
                from Comparison.pilot_usage import audited_execute
                from scripts.stage49_verification import load_prices
                prices,price_metadata=load_prices(ROOT/'config/stage49_pilot_prices.json')
                rows=audited_execute(execute,Validation,args.sources,args.field_rules,args.state_rules,args.out,
                    max_requests=args.max_api_requests,prices=prices,price_metadata=price_metadata,**settings)
            else:
                rows=execute(args.sources,args.field_rules,args.state_rules,args.out,**settings)
            print(f'RUN COMPLETE: {len(rows)} accounted cases; no accuracy computed; inspect coverage.json')
        else:
            report=score(args.run_dir,args.labels,args.out,mappings_path=args.llm_mappings,price_path=args.price_table)
            print('SCORE COMPLETE: '+report['partition']+'; '+str(report['groups']['pooled_all']['labeled_binary_cases'])+' eligible binary labels')
        return 0
    except (OSError,ValueError,KeyError,TypeError,RuntimeError) as exc:
        print('STOP: '+str(exc),file=sys.stderr);return 2


if __name__=='__main__':
    raise SystemExit(main())
