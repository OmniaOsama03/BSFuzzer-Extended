#!/usr/bin/env python3
"""Freeze five ESP32 Passkey Entry schedules with explicit equal case/time budgets.

OFFLINE ONLY: does not run the radio, approve the 260 original authenticated
state sequences, generate new mutation values, or invent a Just Works baseline.
The *same* five seed identifiers and budgets must later be applied to the
separately verified Just Works configuration before any final comparison.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from scripts import stage339_experiment_planner as scheduler
from scripts.stage3312_preflight import frozen_inputs,atomic_json,EXPECTED_XML_SHA,source_fingerprint


def make_matrix(plan_dir,out_dir,*,case_budget,runtime_seconds):
    if type(case_budget) is not int or not 1<=case_budget<=607:
        raise ValueError('Case budget must be explicit 1..607; no silent replacement/recycling')
    if type(runtime_seconds) is not int or not 1<=runtime_seconds<=18000:
        raise ValueError('Runtime budget must be explicit 1..18000 seconds')
    output=Path(out_dir).expanduser().resolve()
    if output==ROOT or ROOT in output.parents or output.exists():
        raise ValueError('Output must be NEW and outside repository')
    os.umask(0o077)
    output.mkdir(parents=True,mode=0o700)
    records=[]
    for seed in scheduler.FIXED_SEEDS:
        dest=output/f'passkey_seed_{seed}'
        rc=scheduler.main(['--plan-dir',str(Path(plan_dir).resolve()),
                    '--out-dir',str(dest),'--seed',str(seed),'--case-budget',str(case_budget)])
        if rc!=0:raise ValueError('Scheduler did not complete for seed '+str(seed))
        checked,manifests,_=frozen_inputs(dest,require_607=(case_budget==607))
        if checked['selected_candidates']!=case_budget:
            raise ValueError('Seed budget mismatch')
        records.append({'seed':seed,'schedule_dir':str(dest),
                        'schedule_sha256':checked['schedule_sha256'],
                        'manifest_sha256':checked['manifest_sha256'],
                        'case_budget':case_budget,'batch_count':len(manifests),
                        'runtime_budget_seconds':runtime_seconds})
    doc={'kind':'stage3312_five_fixed_seed_ESP32_passkey_matrix',
         'created_utc':datetime.now(timezone.utc).isoformat(),
         'pairing_mode':'sc_passkey','DUT':'ESP32_ESP_BLE_SECURITY',
         'fixed_seeds':list(scheduler.FIXED_SEEDS),
         'mutations_are_exact_original_dataset_values':True,
         'case_selection':'seeded_permutation_without_replacement',
         'case_budget_per_configuration':case_budget,
         'time_budget_seconds_per_configuration':runtime_seconds,
         'canonical_available_candidates':607,
         'original_field_occurrences_eligible':517,
         'original_state_sequences_eligible_fresh_link_only':90,
         'original_state_sequences_blocked_from_authenticated_replay':260,
         'phase3_IRK_excluded_from_canonical_count':True,
         'reference_model':'LE_SC_pairing_union_v1',
         'reviewed_metadata_sha256':EXPECTED_XML_SHA,
         'source_fingerprint':source_fingerprint(),
         'passkey_is_fixed_fixture_and_not_persisted_here':True,
         'requires_independent_serial_file_evidence':True,
         'same_hardware_required_for_JW_Passkey_comparison':True,
         'matched_JW_case_time_budgets_verified':False,
         'post_mutation_continuation':'explicit_target_specific_only',
         'unsupported_state_seeds_replaced':False,
         'all_candidate_executor_preflights_completed':False,
         'all_hardware_cases_completed':False,
         'final_comparative_coverage_valid':False,
         'schedules':records}
    atomic_json(output/'experiment_matrix.json',doc)
    return output/'experiment_matrix.json'


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan-dir',required=True,type=Path)
    p.add_argument('--out-dir',required=True,type=Path)
    p.add_argument('--case-budget',type=int,required=True)
    p.add_argument('--runtime-seconds',type=int,required=True)
    a=p.parse_args(argv)
    try:
        result=make_matrix(a.plan_dir,a.out_dir,case_budget=a.case_budget,
                           runtime_seconds=a.runtime_seconds)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('GATE: STOP / FIVE-SEED MATRIX: '+str(exc),file=sys.stderr)
        return 2
    print('EXPERIMENT_MATRIX='+str(result))
    print('GATE: FIVE PASSKEY SCHEDULES FROZEN OFFLINE; NO BLE; JUST WORKS PARITY STILL PENDING')
    return 0

if __name__=='__main__':sys.exit(main())
