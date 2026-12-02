#!/usr/bin/env python3
"""Stage 3.3.9: deterministic, read-only mapping/inventory and bounded manifests.

All 350 original state seeds and 4149 original *field occurrences* remain
accounted for, including ineligible ones. Never rewrites source mutations or
converts abbreviated original SC paths into a fabricated 20-round Passkey path.

Selected manifests are DEVELOPMENT manifests for the existing guarded
Fuzz_Session runner. They are NOT final equal-budget Just Works/Passkey results.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from audit_stage338_inventory import inventory
from audit_stage337_eligibility import audit as audit_states
from srcs.Test_Seq_Generation.pairing_coverage_model import MODEL_ID, STATES, TRANSITIONS

# Five reproducible proposal seeds. Frozen HERE, not chosen by hidden RNG.
FIXED_SEEDS=(72311,72322,72333,72344,72355)
MAX_BATCH=16  # current reviewed integrated runner's bounded batch size


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def map_state(seed):
    """Diagnose required checkpoint; authorization remains with Stage337 validator.

    The source has abbreviated SC paths (max 14 tokens), NOT complete 20-round
    authenticated Passkey sequences. Mapping a packet label to a checkpoint is
    *not* permission to replay it from an invented prefix.
    """
    tokens=seed.get('original_tokens') or seed.get('path_unmodified') or []
    if isinstance(tokens,str):tokens=tokens.split(',')
    tokens=tuple(tokens)
    if any(x in tokens for x in ('smp_identity_information_pkt','smp_identity_address_information_pkt',
                                  'smp_signing_information_pkt','smp_encryption_information_pkt',
                                  'smp_master_identification_pkt')):
        return 'phase3_requires_verified_encrypted_context'
    if any(x in tokens for x in ('ll_enc_req_pkt','ll_enc_rsp_pkt','ll_start_enc_req_pkt',
                                  'll_start_enc_rsp_pkt','ll_pause_enc_req_pkt','ll_pause_enc_rsp_pkt')):
        return 'encryption_requires_verified_DHKey_and_LL_context'
    if any(x in tokens for x in ('smp_pairing_confirm_pkt','smp_pairing_random_pkt',
                                  'smp_pairing_dhkey_check_pkt','smp_pairing_public_key_pkt')):
        return 'authentication_requires_explicit_20_round_mapping'
    return 'fresh_link_or_other_unrecognized_path'


def planned_catalog(plan_dir):
    summary,fields,states=inventory(plan_dir)
    field_ready=[];state_ready=[];state_audit=[]
    for entry in fields:
        if entry['readiness']=='READY_STATIC':
            field_ready.append({'kind':'field', 'target':entry['supported_target'],
                                'seed_index_1_based':entry['seed_index_1_based'],
                                **({'round_1_based':entry['round_1_based']}
                                   if entry['round_1_based'] is not None else {})})
    for row in states:
        seed_index=row['state_seed_index_1_based']
        authorized=row.get('readiness')=='ELIGIBLE_FRESH_LINK_ONLY'
        # The previous audit is source-version-dependent; NEVER infer readiness
        # from the mere presence/absence of a candidate checkpoint label.
        state_audit.append({'state_seed_index_1_based':seed_index,
                            'fresh_link_eligible':bool(authorized),
                            'checkpoint_candidate':map_state(row),
                            'authenticated_replay_authorized':False,
                            'original_seed_preserved':True,
                            'original_block_reason':row.get('blocked_reason')})
        if authorized:state_ready.append({'kind':'original_state_early',
                                          'state_seed_index_1_based':seed_index})
    if len(fields)!=4149 or len(states)!=350:
        raise ValueError('Original dataset counts unexpectedly changed: STOP, audit before scheduling')
    if summary['total_original_state_seeds']!=350:
        raise ValueError('Audit/source state count mismatch')
    unique=set()
    for c in field_ready+state_ready:
        key=json.dumps(c,sort_keys=True)
        if key in unique:raise ValueError('Duplicate candidate in deterministic catalog')
        unique.add(key)
    return summary,fields,state_audit,field_ready,state_ready


def make_schedule(plan_dir, *, seed, budget, include_early_state=True):
    if type(seed) is not int or seed not in FIXED_SEEDS:
        raise ValueError('Seed must be one of the FIVE declared fixed seeds')
    if type(budget) is not int or budget<1:
        raise ValueError('Explicit positive case budget required')
    summary,fields,states,field_ready,state_ready=planned_catalog(plan_dir)
    mapped_counts=dict(sorted(Counter(x['checkpoint_candidate'] for x in states).items()))
    options=field_ready+(state_ready if include_early_state else [])
    if budget>len(options):
        raise ValueError(f'Budget {budget} exceeds {len(options)} distinct eligible cases; no silent recycling')
    # Existing mutation VALUES are never RNG-generated. The five RNG seeds
    # only shuffle *case selection/order*; fixed, reproducible for each mode.
    random.Random(seed).shuffle(options)
    chosen=options[:budget]
    batches=[{'schema_version':2,'cases':chosen[i:i+MAX_BATCH]}
             for i in range(0,len(chosen),MAX_BATCH)]
    return {
        'kind':'stage339_deterministic_reviewed_development_schedule',
        'schema_version':1,'reference_model':MODEL_ID,
        'frozen_denominators':{'states':len(STATES),'transitions':len(TRANSITIONS)},
        'seed':seed,'case_budget':budget,'original_state_seeds_total':len(states),
        'original_field_occurrences_total':len(fields),
        'field_static_eligible_occurrences':len(field_ready),
        'fresh_link_exact_original_state_eligible':len(state_ready),
        'state_requires_auth_or_other_review':len(states)-len(state_ready),
        'authenticated_state_replay_authorized_count':0,
        'phase3_IRK_candidates_not_in_canonical_loop':'separate_existing_explicit_probe_only',
        'candidate_count':len(options),
        'mapped_checkpoint_categories':mapped_counts,
        'blocked_field_occurrences':len(fields)-len(field_ready),
        'static_ready_does_not_prove_execution':True,
        'selected_cases':chosen,'batch_count':len(batches),
        'case_budget_equal_to_JustWorks':'MUST_BE_VERIFIED_SEPARATELY',
        'time_budget_equal_to_JustWorks':'MUST_BE_VERIFIED_SEPARATELY',
        'final_comparative_coverage':'NOT_YET_AUTHORIZED',
        'sources':{'plan_summary_sha256':digest(Path(plan_dir)/'summary.json'),
                   'reference_model_sha256':digest(ROOT/'srcs/Test_Seq_Generation/pairing_coverage_model.py'),
                   'stage339_scheduler_sha256':digest(ROOT/'scripts/stage339_experiment_planner.py'),
                   'state_seed_sha256':audit_states(plan_dir)['source_seed_sha256'],
                   'field_seed_sha256':summary.get('source_field_seed_sha256')},
    }, batches, states, fields


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--plan-dir',required=True,type=Path)
    ap.add_argument('--out-dir',required=True,type=Path)
    ap.add_argument('--seed',required=True,type=int,choices=FIXED_SEEDS)
    ap.add_argument('--case-budget',required=True,type=int)
    ap.add_argument('--exclude-early-state',action='store_true')
    args=ap.parse_args(argv)
    try:
        out=args.out_dir.expanduser().resolve()
        if out==ROOT or ROOT in out.parents or out.exists():
            raise ValueError('Output directory must be NEW and OUTSIDE repository')
        summary,batches,states,fields=make_schedule(
            args.plan_dir,seed=args.seed,budget=args.case_budget,
            include_early_state=not args.exclude_early_state)
        os.umask(0o077)
        out.mkdir(parents=True,mode=0o700)
        summary['generated_utc']=datetime.now(timezone.utc).isoformat()
        summary['plan_dir']=str(Path(args.plan_dir).resolve())
        for name,rows in (('state_mapping.jsonl',states),('original_field_inventory.jsonl',fields)):
            with (out/name).open('w') as f:
                for row in rows:f.write(json.dumps(row,sort_keys=True)+'\n')
        manifest_hashes={}
        for i,batch in enumerate(batches,1):
            filename=f'manifest_{i:03d}.json'
            (out/filename).write_text(json.dumps(batch,indent=2)+'\n')
            manifest_hashes[filename]=digest(out/filename)
        summary['manifest_sha256']=manifest_hashes
        (out/'schedule.json').write_text(json.dumps(summary,indent=2)+'\n')
        print('STAGE 3.3.9 CONSERVATIVE MAPPING AND REPRODUCIBLE SCHEDULING')
        for key in ('original_field_occurrences_total','field_static_eligible_occurrences',
                    'blocked_field_occurrences','original_state_seeds_total',
                    'fresh_link_exact_original_state_eligible','state_requires_auth_or_other_review',
                    'authenticated_state_replay_authorized_count','candidate_count',
                    'case_budget','batch_count'):
            print(f'{key}: {summary[key]}')
        print('SCHEDULE_DIR='+str(out))
        print('NO BLE / NO MUTATION BYTES ALTERED / NO IMPLIED AUTHENTICATED STATE REPLAY')
        return 0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError) as exc:
        print('STOP / OFFLINE CATALOG:',exc,file=sys.stderr)
        return 2

if __name__=='__main__':sys.exit(main())
