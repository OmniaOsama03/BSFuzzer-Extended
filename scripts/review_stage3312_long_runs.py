#!/usr/bin/env python3
"""Read-only experimental-readiness accounting for bounded Passkey campaigns.

Rechecks each completed child campaign, merges ONLY independently reviewed
observed host coverage using LE_SC_pairing_union_v1, and preserves timeouts,
failures, unverified device identity, and missing batches as distinct outcomes.
Even five passing runs are not proof of RF delivery or fair Just Works parity.
"""
from __future__ import annotations
import argparse
import itertools
import json
import math
from pathlib import Path
import statistics
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.run_stage339_batches import inspect_schedule, verified_batch_summary
from scripts.review_stage339_coverage import review_campaign
from srcs.Test_Seq_Generation.pairing_coverage_model import merge_reports, MODEL_ID
from scripts.stage339_experiment_planner import FIXED_SEEDS

KIND='stage3312_long_campaign_read_only_v1'


def require(ok,message):
    if not ok:raise ValueError(message)


def review_one(schedule_dir,run_dir):
    schedule,plan,manifests=inspect_schedule(schedule_dir)
    run_dir=Path(run_dir).expanduser().resolve()
    run=json.loads((run_dir/'batch_summary.json').read_text())
    require(run.get('kind')=='stage339_bounded_host_development','Unrecognized batch runner')
    require(run.get('experiment_seed')==schedule['seed'],'Seed mismatch')
    require(run.get('planned_cases')==schedule['case_budget'] and
            run.get('planned_batches')==len(manifests),'Scheduled counts mismatch')
    require(run.get('schedule_sha256') is not None,'Missing Stage3312 frozen schedule provenance')
    from scripts.stage339_experiment_planner import digest
    require(run['schedule_sha256']==digest(Path(schedule_dir)/'schedule.json'),'Schedule changed after run')
    require(run.get('plan_summary_sha256')==digest(plan/'summary.json'),'Plan changed after run')
    require(run.get('pairing_reference_model')==MODEL_ID,'Reference model mismatch')
    require(run.get('device_evidence_mode') in ('serial_file','host_only'),'Unsupported evidence mode')
    require(run.get('runtime_policy')=='absolute_monotonic_deadline_including_running_child_no_hidden_retries',
            'Runtime policy not verified')
    require(type(run.get('time_limit_seconds')) is int and 1<=run['time_limit_seconds']<=18000,
            'Invalid time limit')
    require(type(run.get('elapsed_seconds')) in (int,float) and run['elapsed_seconds']>=0,
            'No elapsed runtime')
    rows=run.get('runs')
    require(isinstance(rows,list) and len(rows)<=len(manifests),'Invalid batch event list')
    require([r.get('batch') for r in rows]==list(range(1,len(rows)+1)),
            'Batch numbers must be an exact, ordered prefix; no hidden retries')
    completed=[];reports=[];evidence_rows=[]
    for index,row in enumerate(rows,1):
        manifest=manifests[index-1]
        require(Path(row.get('manifest','')).resolve()==manifest,
                'Batch manifest differs from frozen schedule')
        if not row.get('completed'):
            require(index==len(rows),'A failed/interrupted batch must be the final attempted batch')
            continue
        require(row.get('returncode')==0 and not row.get('timed_out'),'Timed-out batch marked complete')
        private_log=run_dir/f'batch_{index:03d}_PRIVATE.log'
        require(private_log.is_file(),'Missing private child log for completed batch')
        require(row.get('child_stdout_sha256')==digest(private_log),
                'Private child log changed after run completion')
        expected=len(json.loads(manifest.read_text())['cases'])
        checked=verified_batch_summary(private_log,expected_cases=expected,
                    evidence_mode=run['device_evidence_mode'],
                    require_device_identity=run.get('require_device_identity',False))
        for name in ('campaign_dir','host_pass_cases','device_identity_correlated_cases','identity_unverified_cases'):
            require(checked[name]==row.get(name),'Batch evidence record differs from live summary: '+name)
        completed.append(row)
        coverage=review_campaign(Path(checked['campaign_dir']))
        require(coverage['model_id']==MODEL_ID and coverage['pairing_mode']=='sc_passkey',
                'Coverage uses a different model/mode')
        reports.append(coverage)
        evidence_rows.append({'batch':index,'cases':expected,
            'campaign_dir':checked['campaign_dir'],
            'host_pass_cases':checked['host_pass_cases'],
            'device_identity_correlated_cases':checked['device_identity_correlated_cases'],
            'identity_unverified_cases':checked['identity_unverified_cases'],
            'coverage_states':coverage['covered_states'],
            'coverage_transitions':coverage['covered_transitions']})
    require(len(completed)==run.get('completed_batches'),'Completed batch count disagrees with summary')
    completed_cases=sum(x['host_pass_cases'] for x in completed)
    identity_cases=sum(x['device_identity_correlated_cases'] for x in completed)
    require(completed_cases==run.get('verified_completed_cases'),'Verified case accounting mismatch')
    require(identity_cases==run.get('device_identity_correlated_cases'),'Device accounting mismatch')
    complete=run.get('status')=='all_scheduled_batches_completed_under_selected_evidence_policy'
    if complete:
        require(len(completed)==len(manifests) and completed_cases==schedule['case_budget'] and
                len(rows)==len(manifests), 'Full completion claimed without all candidates')
    else:
        require(completed_cases<=schedule['case_budget'] and len(completed)<len(manifests),
                'Incomplete status contradicts completed manifest set')
    total_coverage=merge_reports(reports,mode='sc_passkey')
    return {'kind':KIND,'seed':schedule['seed'],'run_dir':str(run_dir),
        'status':run['status'],'complete_under_selected_host_policy':complete,
        'time_limit_seconds':run['time_limit_seconds'],
        'reported_elapsed_seconds':run['elapsed_seconds'],
        'planned_cases':schedule['case_budget'],'verified_completed_cases':completed_cases,
        'device_identity_correlated_cases':identity_cases,
        'device_identity_unverified_cases':sum(x['identity_unverified_cases'] for x in completed),
        'planned_batches':len(manifests),'completed_batches':len(completed),
        'attempted_batches':len(rows),'evidence_mode':run['device_evidence_mode'],
        'coverage_lower_bound':total_coverage,
        'completed_batch_records':evidence_rows,
        'classification':('HOST_COMPLETE_DEVICE_IDENTITY_CORRELATED' if
            complete and identity_cases==completed_cases and run['device_evidence_mode']=='serial_file' else
            'HOST_COMPLETE_BUT_DEVICE_UNVERIFIED' if complete else 'INCOMPLETE_OR_STOPPED'),
        'known_excluded_original_state_sequences':260,
        'authenticated_state_replay_authorized':0,
        'independent_RF_delivery_verified':False,'bluetooth_spec_verdict':'NOT_EVALUATED',
        'final_equal_budget_JustWorks_comparison_valid':False}


def bootstrap95(values):
    """Deterministic percentile bootstrap of seed-wise fractions (5^5 samples)."""
    if len(values)!=5:raise ValueError('Five independent fixed-seed fractions required')
    sample_means=sorted(sum(s)/5 for s in itertools.product(values,repeat=5))
    return [round(sample_means[math.floor(.025*(len(sample_means)-1))],5),
            round(sample_means[math.ceil(.975*(len(sample_means)-1))],5)]


def review_many(pairs,*,require_five=False):
    records=[review_one(s,r) for s,r in pairs]
    require(len({r['run_dir'] for r in records})==len(records),'Duplicate run supplied')
    require(len({r['seed'] for r in records})==len(records),'Duplicate fixed seed supplied')
    require(len({r['planned_cases'] for r in records})==1,'Different case budgets mixed')
    require(len({r['time_limit_seconds'] for r in records})==1,'Different time budgets mixed')
    require(len({r['evidence_mode'] for r in records})==1,'Different evidence modes mixed')
    if require_five:require(set(r['seed'] for r in records)==set(FIXED_SEEDS),
                          'Five exact fixed seeds required')
    result={'kind':'stage3312_five_seed_development_review',
            'seeds':[r['seed'] for r in records],
            'case_budget_per_seed':records[0]['planned_cases'],
            'runtime_budget_seconds_per_seed':records[0]['time_limit_seconds'],
            'runs':records,'all_selected_host_complete':all(r['complete_under_selected_host_policy'] for r in records),
            'all_device_identity_correlated':all(r['classification']=='HOST_COMPLETE_DEVICE_IDENTITY_CORRELATED' for r in records),
            'JustWorks_comparison_completed':False,
            'final_contract_experiment_valid':False}
    if require_five:
        for label in ('state_fraction','transition_fraction','mode_reachable_state_fraction',
                      'mode_reachable_transition_fraction','shared_core_state_fraction','shared_core_transition_fraction'):
            samples=[r['coverage_lower_bound'][label] for r in records]
            result[label+'_seed_mean']=statistics.mean(samples)
            result[label+'_bootstrap95_exploratory']=bootstrap95(samples)
        result['uncertainty_caveat']='Exploratory uncertainty on conservative observed host coverage; not a matched Just Works comparison'
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pair',action='append',nargs=2,required=True,metavar=('SCHEDULE_DIR','RUN_DIR'))
    p.add_argument('--five-fixed-seeds',action='store_true')
    a=p.parse_args(argv)
    try: result=review_many(a.pair,require_five=a.five_fixed_seeds)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('GATE: STOP / EXPERIMENT REVIEW: '+str(exc),file=sys.stderr);return 2
    print(json.dumps(result,indent=2))
    print('GATE: DEVELOPMENT EVIDENCE REVIEWED; FINAL JUST WORKS PARITY NOT ESTABLISHED')
    return 0

if __name__=='__main__':sys.exit(main())
