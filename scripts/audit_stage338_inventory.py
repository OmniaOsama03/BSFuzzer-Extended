#!/usr/bin/env python3
"""Stage338 inventory: classify EVERY original field occurrence and state seed.

NO mutation generation, Bluetooth interaction, automatic seed selection, or
source-file changes. A READY_STATIC entry is not execution/coverage evidence.
Missing XML or unsupported layouts are retained with explicit reasons.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
import plan_stage33_mutations as planner
import review_stage33_execution as reviewer
from audit_stage337_eligibility import audit as audit_state
from run_stage338_integrated import TARGETS
from srcs.Test_Seq_Generation.xml_metadata_selection import select_xml_metadata


def inventory(plan_dir):
    verified=reviewer.inspect(Path(plan_dir))
    source, fields = (None, None)
    cfg=json.loads(planner.CONFIG.read_text())
    provider=cfg['llm']['model_provider']
    source=planner.resolve_config_path(cfg['semfuzz']['field_seed_file_path'],provider)
    fields=json.loads(source.read_text())
    configured=planner.resolve_config_path(cfg['semfuzz']['xml_file_path'],provider)
    selected=select_xml_metadata(str(configured))
    metadata=planner.xml_metadata(Path(selected.path))
    target_by_key={(packet,layer,field):(target,size,needs_round)
        for target,(packet,layer,field,size,needs_round) in TARGETS.items()
        if target!='phase3_identity_irk'}
    rows=[]
    for row in verified['field_rows']:
        source_seed=row['mutation_unmodified']
        result={'candidate_index_in_original_loop':row['candidate_index_in_current_field_loop'],
                'seed_index_1_based':row['seed_index_1_based'],
                'selected_packet_key':row['selected_packet_key'],
                'round_1_based':row['round_1_based'],
                'canonical_step_index_0_based':row['step_index_0_based'],
                'original_mutation':source_seed,
                'original_planner_xml_precheck':row['xml_precheck'],
                'execution_authorized':False}
        if (type(source_seed) is not list or len(source_seed)!=4 or
                not all(isinstance(x,str) for x in source_seed)):
            result.update({'readiness':'BLOCKED','reason':'malformed_original_mutation'})
        else:
            key=tuple(source_seed[:3])
            info=target_by_key.get(key)
            if not info or source_seed[0]!=row['selected_packet_key']:
                result.update({'readiness':'BLOCKED','reason':'not_a_supported_SMP_payload_field'})
            else:
                target,size,needs_round=info
                reason=None
                xml_check=planner.check_width(source_seed,metadata)
                if xml_check!='xml_precheck_ok':reason=xml_check
                else:
                    try:
                        value=bytes.fromhex(source_seed[3])
                    except ValueError:reason='invalid_hex'
                    else:
                        if len(value)!=size:reason='requires_exact_octet_width_no_padding'
                if not reason and needs_round and not 1<=row['round_1_based']<=20:
                    reason='round_not_in_1_to_20'
                result.update({'readiness':'BLOCKED' if reason else 'READY_STATIC',
                               'reason':reason,'supported_target':target,
                               'xml_precheck_current':xml_check})
        rows.append(result)
    state=audit_state(plan_dir)
    counts=Counter(row['readiness'] for row in rows)
    reasons=Counter(row.get('reason') for row in rows if row.get('reason'))
    summary={'schema_version':1,'kind':'stage338_readonly_original_mutation_inventory',
             'generated_utc':datetime.now(timezone.utc).isoformat(),
             'planner_summary_sha256':planner.digest(Path(plan_dir)/'summary.json'),
             'source_field_seed_sha256':planner.digest(source),
             'xml':{'path':selected.path,'sha256':selected.sha256,'source':selected.source},
             'total_field_occurrences':len(rows), 'field_ready_static_only':counts['READY_STATIC'],
             'field_blocked':counts['BLOCKED'],
             'field_blocked_reasons':dict(sorted(reasons.items())),
             'total_original_state_seeds':state['all_original_seeds'],
             'state_eligible_fresh_link_only':state['eligible_fresh_link_only'],
             'state_blocked_requires_mapping':state['blocked_no_state_reinterpretation'],
             'state_blocked_reasons':state['blocked_reasons'],
             'phase3_irk':'not_in_canonical_field_occurrences; explicit separate probe',
             'unsupported_authentication_state_mappings':'NOT_IMPLEMENTED',
             'coverage':'NOT_COMPUTED', 'execution_authorized':0,
             'notes':['No original mutation values are modified or omitted.',
                     'READY_STATIC means candidate for a separate explicit preflight, not approval to transmit.',
                     'No final stochastic mutation-generation/budget policy is set.']}
    return summary,rows,state['individual_seeds']


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--plan-dir',required=True,type=Path)
    ap.add_argument('--out-dir',type=Path,help='Nonexisting report directory outside repository')
    args=ap.parse_args(argv)
    try:
        summary,fields,states=inventory(args.plan_dir)
        if args.out_dir:
            dest=args.out_dir.expanduser().resolve()
            if dest==ROOT or ROOT in dest.parents or dest.exists():
                raise ValueError('Output must be a NEW directory outside the repository')
            os.umask(0o077)
            dest.mkdir(parents=True,mode=0o700)
            (dest/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
            for name,data in [('field_inventory.jsonl',fields),('state_inventory.jsonl',states)]:
                with (dest/name).open('w') as f:
                    for row in data:f.write(json.dumps(row,sort_keys=True)+'\n')
        print('STAGE 3.3.8 READ-ONLY INVENTORY')
        print(json.dumps(summary,indent=2))
        if args.out_dir:print('REPORT='+str(dest))
        print('NO BLE; NO NEW GENERATION; NOTHING SCHEDULED OR SKIPPED SILENTLY.')
        return 0
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('GATE: STOP / INVENTORY:',str(exc))
        return 2

if __name__=='__main__':sys.exit(main())
