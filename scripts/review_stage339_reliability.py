#!/usr/bin/env python3
"""Review >=3 independent single-case unattended runs. No BLE operations."""
import argparse
import json
from pathlib import Path
import sys
from scripts.review_stage339_unattended import review

def wilson(passed,n,z=1.95996398454):
    if n<1:raise ValueError('No attempts')
    p=passed/n;den=1+z*z/n
    center=(p+z*z/(2*n))/den
    d=z*(p*(1-p)/n+z*z/(4*n*n))**0.5/den
    return [round(max(0,center-d),4),round(min(1,center+d),4)]

def aggregate(directories):
    dirs=[Path(d).expanduser().resolve() for d in directories]
    if not 3<=len(dirs)<=10 or len(set(dirs))!=len(dirs):
        raise ValueError('Supply 3..10 different run directories; do not reuse a run')
    results=[review(d) for d in dirs]
    if any(r['requested']!=1 for r in results):
        raise ValueError('Reliability smoke requires exactly one case per run')
    if len({r['evidence_mode'] for r in results})!=1:
        raise ValueError('Do not combine host_only with serial_file in one reliability summary')
    passed=sum(not r['stopped'] and r['host_pass']==1 for r in results)
    device=sum(not r['stopped'] and r['device_identity_correlated']==1 for r in results)
    n=len(results)
    return {'kind':'stage339_three_or_more_independent_development_repetitions',
            'attempts':n,'host_pass':passed,'device_identity_correlated':device,
            'host_pass_fraction':passed/n,'host_pass_wilson95':wilson(passed,n),
            'gate':'HOST_ALL_COMPLETED_IDENTITY_CORRELATED' if passed==device==n else
                   'HOST_ALL_COMPLETED_DEVICE_UNVERIFIED' if passed==n else
                   'STOP_INCOMPLETE_OR_FAILED',
            'final_long_campaign_reliability_proven':False,
            'final_equal_budget_justworks_comparison_proven':False,
            'runs':results}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir',required=True,action='append',type=Path)
    args=p.parse_args(argv)
    try:out=aggregate(args.run_dir)
    except (ValueError,OSError,KeyError,TypeError) as e:
        print('GATE: STOP / RELIABILITY REVIEW:',e,file=sys.stderr);return 2
    print('STAGE339 REPEATED RELIABILITY DEVELOPMENT REVIEW (READ-ONLY)')
    print(json.dumps(out,indent=2))
    return 0 if out['host_pass']==out['attempts'] else 2
if __name__=='__main__':sys.exit(main())
