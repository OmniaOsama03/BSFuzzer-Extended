"""Final-scope audit tools. Read-only source evaluation; no hardware or paid API."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'srcs'))
from Comparison.inputs import frozen_rules, load_cases, write_json, write_rows, file_hash, load_json, require
from Comparison.runner import reference, make_output, coverage_summary
from Comparison.scope_audit import candidates
from Comparison.pilot_usage import sdk_smoke


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    sub.add_parser('sdk-check',help='installed SDK with mock HTTP only; budget check')
    a=sub.add_parser('scope',help='prediction-free candidate worksheet on saved traces');a.add_argument('--sources',type=Path,required=True);a.add_argument('--out',type=Path,required=True)
    args=p.parse_args(argv)
    if args.command=='sdk-check':
        print(json.dumps(sdk_smoke(),indent=2));print('SDK CHECK PASS: mock HTTP only; no API key or paid requests');return 0
    spec=load_json(ROOT/'rules/reviewed/specification_scope.json')
    require(all(file_hash(ROOT/path)==expected for path,expected in spec['pdf_sha256'].items()), 'specification PDF hash mismatch')
    rules,ruleset,contracts=frozen_rules();cases=load_cases(args.sources)
    refs=[reference(c,ROOT/'result/log_file/Esp32/answer_result1_converted.json',ROOT/'result/log_file/Esp32/answer_result2.json') for c in cases]
    rows=[candidates(c,r,rules,contracts) for c,r in zip(cases,refs)]
    make_output(args.out);write_rows(args.out/'scope_candidates.jsonl',rows)
    from collections import Counter
    summary={'cases':len(rows),'approved_rules':len(rules),'campaign_contracts':len(contracts),
             'shared_projection_available':sum(r['shared_projection_available'] for r in rows),
             'no_suggested_match':sum(not r['candidate_rules'] for r in rows),
             'source_statuses':dict(Counter(r['source_status'] for r in rows)),
             'scope_approved':0,'ground_truth_read':False,'accuracy_computed':False,
             'group_counts':dict(Counter(r['pairing']+'/'+r['branch'] for r in rows)),
             'ruleset_sha256':ruleset['sha256'],'specification_hashes_verified':True}
    write_json(args.out/'summary.json',summary);print(json.dumps(summary,indent=2));return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except (OSError,ValueError,ImportError,RuntimeError) as exc:
        print('STOP:',exc,file=sys.stderr);raise SystemExit(2)
