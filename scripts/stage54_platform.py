#!/usr/bin/env python3
"""Development/pilot experimental platform. Reuses verified Stage 5.3 worker,
Stage 3 Passkey executor and Stage 4 paired validator. No held-out promotion.

Plan/collect/review/prepare/labels/score are offline. Hardware and paid model
requests require explicit acknowledgements. No automatic retries or overwrite.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import redirect_stdout
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import random
import shutil
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'srcs'), str(ROOT/'scripts')]
from srcs.Generation import candidates as c, execution as e
from srcs.Comparison import campaign_metrics as m
from scripts import stage53_execute as jw, stage5_generate as gen
from scripts import stage339_experiment_planner as pk

CONFIGS = ('bsfuzzer_justworks','bsfuzzer_passkey','direct_llm_justworks','template_justworks')
SEEDS = tuple(pk.FIXED_SEEDS)
FORMAT = 'stage54-development-plan-1'


def external(path):
    path = Path(path).expanduser().resolve()
    e.require(path != ROOT and ROOT not in path.parents, 'experiment paths must be outside repository')
    return path


def code_receipt():
    paths = [Path(__file__), Path(m.__file__), ROOT/'scripts/stage339_experiment_planner.py',
             ROOT/'scripts/run_stage339_batches.py',ROOT/'scripts/review_stage339_coverage.py',
             ROOT/'scripts/review_stage339_unattended.py',ROOT/'srcs/Oracle/adapters/campaign.py',
             ROOT/'srcs/Comparison/inputs.py',ROOT/'srcs/Comparison/runner.py',ROOT/'srcs/Comparison/metrics.py',
             ROOT/'scripts/paired_validation.py']
    return {str(p.relative_to(ROOT)): c.file_hash(p) for p in paths}


def checked_config(config):
    keys = {'format','purpose','seeds','fields','states','seconds','generation_fields','generation_states','validation_api_requests'}
    e.require(type(config) is dict and set(config)==keys and config['format']=='stage54-config-1' and
              config['purpose']=='development_pilot', 'invalid config or unsupported final partition')
    seeds=config['seeds']
    e.require(type(seeds) is list and seeds and all(type(s) is int and s in SEEDS for s in seeds) and
              len(set(seeds))==len(seeds), 'seeds must be distinct declared seeds')
    for key in ('fields','states','generation_fields','generation_states'):
        e.require(type(config[key]) is int and 0<=config[key]<=100, 'invalid '+key)
    e.require(0<config['fields']+config['states']<=100 and
              config['fields']<=config['generation_fields'] and config['states']<=config['generation_states'],
              'invalid execution/generation allocation')
    e.require(type(config['seconds']) is int and 1<=config['seconds']<=18000, 'invalid runtime budget')
    e.require(type(config['validation_api_requests']) is int and config['validation_api_requests']>=0, 'invalid validation budget')
    return config


def matrix(config):
    config=checked_config(config)
    return {'format':'stage54-matrix-1','configuration':config,'configuration_sha256':c.digest(config),
            'runs':[{'configuration':name,'seed':seed,'case_budget':config['fields']+config['states'],
                     'runtime_budget_seconds':config['seconds']} for seed in config['seeds'] for name in CONFIGS],
            'five_seed_design':set(config['seeds'])==set(SEEDS),'final_experiment_authorized':False,
            'fairness_limitations':['Original corpus cached; historical generation budget unknown.',
                'Passkey scheduler has a different native inventory and branch allocation.',
                'Just Works and Passkey coverage evidence and executor depth differ.'],
            'code_sha256':code_receipt()}


def seeded_select(rows, generator, seed, fields, states):
    """Sample eligible occurrences without replacement, then shuffle order.
    Keep shortages explicit; never fill them from another branch or generator.
    """
    e.require(type(fields) is int and type(states) is int and fields>=0 and states>=0 and fields+states>0,
              'invalid schedule counts')
    c.preview_legacy(rows)
    e.require(all(r['generator']==generator and r['seed']==seed for r in rows),'mixed seed/generator inventory')
    selected=[]; allocations={}
    for branch, budget in [('field',fields),('state',states)]:
        eligible=[r for r in rows if r['branch']==branch and r['status']=='static_eligible']
        rng=random.Random(int(c.digest([seed,generator,branch,'stage54-selection-v1']),16))
        rng.shuffle(eligible)
        chosen=eligible[:budget]
        allocations[branch]={'requested':budget,'eligible':len(eligible),'scheduled':len(chosen),'unfilled':budget-len(chosen)}
        selected.extend(chosen)
    rng=random.Random(int(c.digest([seed,generator,'stage54-order-v1']),16));rng.shuffle(selected)
    return [{'number':n,'candidate':row,**e.identities(row)} for n,row in enumerate(selected,1)],allocations


def jw_plan_document(directory, config, generator, seed):
    config=checked_config(config)
    e.require(seed in config['seeds'] and generator in c.GENERATORS,'run not in configured matrix')
    rows,receipt=jw.load_generation(directory/'generation'/generator,generator)
    e.require(receipt['seed']==seed,'generation seed mismatch')
    gm=e.read_json(directory/'generation'/generator/'manifest.json')
    if generator!='bsfuzzer':
        e.require(gm['requested']=={'field':config['generation_fields'],'state':config['generation_states']},
                  'generation budget differs from configuration')
    schedule,allocations=seeded_select(rows,generator,seed,config['fields'],config['states'])
    e.require(bool(schedule),'no eligible candidates for requested branches')
    plan={'format':FORMAT,'partition':'development','purpose':'development_pilot','pairing':c.PAIRING,
          'scope':c.SCOPE,'seed':seed,'generators':[generator],'configuration':config,
          'configuration_sha256':c.digest(config),'generation_runs':{generator:receipt},
          'schedule':schedule,'allocation':allocations,'selection_policy':'seeded_eligible_occurrence_shuffle_no_replacement_v1',
          'code_sha256':jw.code_hashes(),'platform_code_sha256':code_receipt(),
          'reference_counts_as_test':False,'final_experiment':False}
    plan['plan_sha256']=c.digest(plan)
    return plan


def make_jw_plan(config, generator, seed, generation_root, out):
    config=checked_config(config)
    source=external(generation_root)/jw.SOURCE_DIRS[generator]
    jw.load_generation(source,generator)
    out=gen.create_output(external(out))
    dest=out/'generation'/generator;dest.mkdir(parents=True)
    for name in e.read_json(source/'summary.json')['artifact_sha256'] | {'summary.json':None}:
        shutil.copyfile(jw.source_file(source,name),dest/name)
    plan=jw_plan_document(out,config,generator,seed)
    e.write_json(out/'plan.json',plan)
    return plan


def verify_jw_plan(directory):
    directory=external(directory)
    plan=e.read_json(directory/'plan.json')
    e.require(plan==jw_plan_document(directory,plan['configuration'],plan['generators'][0],plan['seed']),
              'seeded plan differs from frozen inputs')
    return plan


def deadline_remaining(deadline_ns, now_ns):
    return max(0,(deadline_ns-now_ns)/1e9)


def run_jw(plan_dir,out,serial_path,port,owned,firmware):
    e.require(owned and firmware,'owned ESP32 and Just Works firmware acknowledgement required')
    serial_path=external(serial_path); e.require(serial_path.is_file(),'external serial capture missing')
    e.require(Path(port).is_absolute() and stat.S_ISCHR(Path(port).stat().st_mode),'dongle serial device missing')
    plan=verify_jw_plan(plan_dir);out=gen.create_output(external(out))
    shutil.copytree(Path(plan_dir)/'generation',out/'generation');shutil.copyfile(Path(plan_dir)/'plan.json',out/'plan.json')
    e.require(verify_jw_plan(out)==plan,'plan snapshot changed')
    (out/'reviewed.xml').write_bytes(gen.XML.read_bytes().replace(b'\r\n',b'\n'))
    e.require(c.file_hash(out/'reviewed.xml')==gen.XML_SHA,'XML snapshot changed')
    (out/'cases').mkdir();ref=out/'reference';ref.mkdir()
    env=jw.live_environment(port)
    manifest={'format':e.RUN_FORMAT,'partition':'development','purpose':'development_pilot',
              'run_id':'s54-'+uuid.uuid4().hex,'plan_sha256':plan['plan_sha256'], 'seed':plan['seed'],
              'generators':plan['generators'],'schedule':plan['schedule'],'generation_runs':plan['generation_runs'],
              'code_sha256':plan['code_sha256'],'platform_code_sha256':plan['platform_code_sha256'],
              'configuration':plan['configuration'],'allocation':plan['allocation'],
              'repo_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
              'started_utc':e.utc(),'pairing':c.PAIRING,'owned_esp32_attested':True,'jw_firmware_attested':True,
              'port':port,'serial_log':str(serial_path),'reference_timeout_seconds':jw.REFERENCE_TIMEOUT,
              'case_timeout_cap_seconds':120,'serial_capture_tail_seconds':jw.SERIAL_TAIL_SECONDS,
              'runtime_policy':'monotonic_candidate_phase_deadline_after_reference; cleanup_overrun_recorded',
              'executor':'one_fresh_legacy_Fuzz_Session_per_case','final_experiment':False}
    e.write_json(out/'run_manifest.json',manifest)
    ref_start=time.monotonic_ns();reference={'status':'failed','reason':None}
    try:
        before=e.serial_start(serial_path);e.write_json(ref/'started.json',{'serial_start':before,'started_utc':e.utc()})
        process=jw.subprocess_case([sys.executable,str(ROOT/'ble_secure_connections_pairing_test.py')],ref/'host.log',env,jw.REFERENCE_TIMEOUT)
        time.sleep(jw.SERIAL_TAIL_SECONDS);serial_receipt=jw.device_slice(ref,serial_path,before)
        reference.update(process=process,serial_receipt=serial_receipt)
        e.require(process['status']=='returned' and process['returncode']==0,'reference process failed')
        from scripts.review_stage3310_justworks_trace import review
        report=review(ref/'host.log',ref/'esp32_complete_lines.log',jw.REFERENCE_CENTRAL)
        e.write_json(ref/'review.json',report);reference['status']='passed'
    except (OSError,ValueError,KeyError,TypeError,KeyboardInterrupt) as exc:
        reference['reason']='reference_gate: '+(str(exc)[:240] or type(exc).__name__)
    reference['elapsed_ns']=time.monotonic_ns()-ref_start
    reference['files']=jw.output_inventory(ref);e.write_json(ref/'receipt.json',reference)
    print('REFERENCE '+reference['status'].upper(),flush=True)
    start_ns=time.monotonic_ns();deadline=start_ns+plan['configuration']['seconds']*10**9
    outcomes=[];stop=None if reference['status']=='passed' else 'reference_gate_not_passed'
    for item in manifest['schedule']:
        if stop is None and deadline_remaining(deadline,time.monotonic_ns())<=0:
            stop='campaign_time_budget_reached'
        if stop is not None:
            outcomes.append(jw.not_started(item,stop));continue
        directory=out/'cases'/f"case_{item['number']:03d}";directory.mkdir()
        e.write_json(directory/'case.json',item)
        try:before=e.serial_start(serial_path)
        except (OSError,ValueError,KeyboardInterrupt):
            stop='serial_start_failed';outcomes.append(jw.not_started(item,stop));continue
        start=time.monotonic_ns();remaining=deadline_remaining(deadline,start)
        if remaining<=0:
            stop='campaign_time_budget_reached';outcomes.append(jw.not_started(item,stop));continue
        timing={'started_utc':e.utc(),'campaign_start_offset_ns':start-start_ns,'serial_start':before}
        e.write_json(directory/'started.json',timing)
        # Recheck after writing dispatch marker. If budget expires in bookkeeping,
        # record a timed-out dispatch (unknown attempt), not a fabricated send.
        remaining=deadline_remaining(deadline,time.monotonic_ns())
        process=({'status':'timed_out','returncode':None} if remaining<=0 else
                 jw.subprocess_case([sys.executable,'-m','scripts.stage53_execute','_worker','--case-dir',str(directory)],
                                    directory/'console.log',env,min(120,remaining)))
        worker_elapsed=time.monotonic_ns()-start
        serial_receipt=None;serial_error=None
        try:
            time.sleep(jw.SERIAL_TAIL_SECONDS);serial_receipt=jw.device_slice(directory,serial_path,before)
        except (OSError,ValueError,KeyboardInterrupt) as exc:
            serial_error='serial_capture: '+(str(exc)[:240] or type(exc).__name__)
        end=time.monotonic_ns()
        outcome=jw.inspect_case(directory,item,process,serial_receipt)
        outcome.update(execution_id=manifest['run_id']+':'+str(item['number']),started_utc=timing['started_utc'],
                       ended_utc=e.utc(),campaign_start_offset_ns=timing['campaign_start_offset_ns'],
                       campaign_end_offset_ns=end-start_ns,worker_elapsed_ns=worker_elapsed,
                       case_wall_elapsed_ns=end-start,serial_error=serial_error)
        e.write_json(directory/'receipt.json',{'process':process,'serial_receipt':serial_receipt,
                     'outcome':outcome,'files':jw.output_inventory(directory)})
        outcomes.append(outcome)
        print(f"CASE {item['number']}/{len(manifest['schedule'])}: {outcome['status']}; attempted={outcome['attempted']}",flush=True)
        if outcome['status']!='completed' or outcome['serial_capture_error']:
            stop='prior_case_stopped_or_evidence_capture_failed'
    e.write_rows(out/'outcomes.jsonl',outcomes);count=jw.exports(out,manifest,outcomes,write=True)
    elapsed=time.monotonic_ns()-start_ns
    summary=jw_summary(manifest,outcomes,reference,elapsed,count)
    summary['artifact_sha256']={name:c.file_hash(out/name) for name in ('run_manifest.json','plan.json','reviewed.xml','outcomes.jsonl','sources.json','trace_mapping.jsonl')}
    summary['case_receipt_sha256']={str(p.relative_to(out)):c.file_hash(p) for p in sorted((out/'cases').glob('*/receipt.json'))}
    summary['reference_receipt_sha256']=c.file_hash(ref/'receipt.json')
    e.write_json(out/'summary.json',summary)
    return summary


def jw_summary(manifest,outcomes,reference,elapsed,count):
    # Reuse the Stage 5.3 accounting, add the requested (not only scheduled)
    # budget and report overrun rather than silently truncating the clock.
    summary=jw.run_summary(manifest,outcomes,reference,elapsed,count)
    budget=sum(v['requested'] for v in manifest['allocation'].values())
    summary.update(format='stage54-jw-summary-1',requested_case_budget=budget,
                   unfilled_generation_slots=budget-len(outcomes),reference_elapsed_ns=reference['elapsed_ns'],
                   runtime_budget_seconds=manifest['configuration']['seconds'],
                   rates=m.execution_rates(summary['total'],elapsed_ns=elapsed,time_budget_seconds=manifest['configuration']['seconds']),
                   candidate_phase_only=True)
    summary['requested_budget_utilization_started']=m.ratio(summary['total']['started'],budget)
    return summary


def review_jw(out):
    out=external(out);plan=verify_jw_plan(out)
    manifest=e.read_json(out/'run_manifest.json');summary=e.read_json(out/'summary.json')
    e.require(manifest['format']==e.RUN_FORMAT and manifest['partition']=='development' and
              manifest['final_experiment'] is False and manifest['pairing']==c.PAIRING and
              manifest['owned_esp32_attested'] is True and manifest['jw_firmware_attested'] is True and
              all(manifest[k]==plan[k] for k in ('plan_sha256','schedule','code_sha256','platform_code_sha256','generators','seed','generation_runs','configuration','allocation')),
              'run manifest/plan mismatch')
    e.require(set(summary['artifact_sha256'])=={'run_manifest.json','plan.json','reviewed.xml','outcomes.jsonl','sources.json','trace_mapping.jsonl'},'artifact inventory mismatch')
    for name,digest in summary['artifact_sha256'].items():
        e.require(c.file_hash(jw.source_file(out,name))==digest,'artifact changed: '+name)
    e.require(c.file_hash(out/'reviewed.xml')==gen.XML_SHA,'XML changed')
    ref=e.read_json(out/'reference/receipt.json')
    e.require(summary['reference_receipt_sha256']==c.file_hash(out/'reference/receipt.json') and
              ref['files']==jw.output_inventory(out/'reference') and
              summary['case_receipt_sha256']=={str(p.relative_to(out)):c.file_hash(p) for p in sorted((out/'cases').glob('*/receipt.json'))},'receipt inventory changed')
    e.require(ref['status'] in ('passed','failed') and type(ref['elapsed_ns']) is int and ref['elapsed_ns']>=0,'invalid reference receipt')
    if ref['status']=='passed':
        from scripts.review_stage3310_justworks_trace import review
        e.require(ref['process']['status']=='returned' and ref['process']['returncode']==0 and
                  review(out/'reference/host.log',out/'reference/esp32_complete_lines.log',jw.REFERENCE_CENTRAL)==e.read_json(out/'reference/review.json'),'reference review mismatch')
    outcomes=e.read_rows(out/'outcomes.jsonl');e.require(len(outcomes)==len(manifest['schedule']),'outcome inventory mismatch')
    stopped=ref['status']!='passed';previous_end=0;budget_ns=manifest['configuration']['seconds']*10**9
    for item,o in zip(manifest['schedule'],outcomes):
        directory=out/'cases'/f"case_{item['number']:03d}"
        if not o['started']:
            e.require(not (directory/'started.json').exists() and not (directory/'receipt.json').exists() and
                      o==jw.not_started(item,o['reason']),'unstarted outcome mismatch');stopped=True;continue
        e.require(not stopped,'worker dispatched after STOP')
        receipt=e.read_json(directory/'receipt.json');e.require(receipt['files']==jw.output_inventory(directory) and
            receipt['outcome']==o and e.read_json(directory/'case.json')==item,'case receipt mismatch')
        observed=jw.inspect_case(directory,item,receipt['process'],receipt['serial_receipt'])
        e.require(all(o[k]==v for k,v in observed.items()),'case review mismatch')
        timing=e.read_json(directory/'started.json')
        e.require(o['execution_id']==manifest['run_id']+':'+str(item['number']) and o['started_utc']==timing['started_utc'] and
                  o['campaign_start_offset_ns']==timing['campaign_start_offset_ns'] and
                  previous_end<=o['campaign_start_offset_ns']<budget_ns and
                  o['campaign_start_offset_ns']<=o['campaign_end_offset_ns']<=summary['campaign_wall_elapsed_ns'] and
                  o['case_wall_elapsed_ns']==o['campaign_end_offset_ns']-o['campaign_start_offset_ns'] and
                  0<=o['worker_elapsed_ns']<=o['case_wall_elapsed_ns'],'case clock/identity mismatch')
        previous_end=o['campaign_end_offset_ns'];stopped=o['status']!='completed' or o['serial_capture_error']
    count=jw.exports(out,manifest,outcomes,write=False)
    expected=jw_summary(manifest,outcomes,ref,summary['campaign_wall_elapsed_ns'],count)
    e.require(all(summary[k]==v for k,v in expected.items()),'summary differs from reviewed evidence')
    return summary


def generation_metrics(directory,generator):
    rows,_=jw.load_generation(directory,generator)
    s=e.read_json(directory/'summary.json');eligible=[r for r in rows if r['status']=='static_eligible']
    elapsed=s['generation_or_import_elapsed_seconds'];e.require(m.nonnegative(elapsed),'invalid generation/import clock')
    identities=[e.identities(r) for r in eligible]
    details=s['details'];transport=details.get('transport')
    return {'proposed':len(rows),'eligible':len(eligible),'eligibility_rate':m.ratio(len(eligible),len(rows)),
            'status_counts':dict(Counter(r['status'] for r in rows)),
            'unique_exact_eligible':len({x['exact_case_sha256'] for x in identities}),
            'unique_normalized_eligible':len({x['normalized_definition_sha256'] for x in identities}),
            'unique_action_eligible':len({x['execution_actions_sha256'] for x in identities}),
            'generation_elapsed_seconds':None if generator=='bsfuzzer' else elapsed,
            'import_elapsed_seconds':elapsed if generator=='bsfuzzer' else None,
            'proposed_per_generation_second':None if generator=='bsfuzzer' else m.ratio(len(rows),elapsed),
            'generation_api_requests':None if generator=='bsfuzzer' else (0 if generator=='template' else transport['observed_requests']),
            'generation_usage_complete':None if generator=='bsfuzzer' else (True if generator=='template' else transport['all_observed_responses_reported_usage']),
            'generation_input_tokens':None if generator=='bsfuzzer' else (0 if generator=='template' else transport['reported_input_tokens'] if transport['all_observed_responses_reported_usage'] else None),
            'reported_generation_input_tokens':None if generator=='bsfuzzer' else (0 if generator=='template' else transport['reported_input_tokens']),
            'generation_output_tokens':None if generator=='bsfuzzer' else (0 if generator=='template' else transport['reported_output_tokens'] if transport['all_observed_responses_reported_usage'] else None),
            'reported_generation_output_tokens':None if generator=='bsfuzzer' else (0 if generator=='template' else transport['reported_output_tokens']),
            'generation_cost_usd_estimate':None if generator=='bsfuzzer' else (0 if generator=='template' else transport.get('observed_token_cost_usd')),
            'cost_is_not_bill':True,'branch_counts':s['branch_counts']}


def plan_passkey(config,seed,plan_dir,out):
    config=checked_config(config);e.require(seed in config['seeds'],'seed outside configured matrix')
    out=gen.create_output(external(out));schedule_dir=out/'schedule'
    rc=pk.main(['--plan-dir',str(external(plan_dir)),'--out-dir',str(schedule_dir),'--seed',str(seed),
                '--case-budget',str(config['fields']+config['states'])])
    e.require(rc==0,'Passkey scheduler failed; preserve output')
    schedule=e.read_json(schedule_dir/'schedule.json')
    e.write_json(out/'platform_plan.json',{'format':'stage54-passkey-plan-1','partition':'development',
        'configuration':config,'configuration_sha256':c.digest(config),'seed':seed,
        'schedule_sha256':c.file_hash(schedule_dir/'schedule.json'),
        'branch_allocation':dict(Counter('state' if r['kind']=='original_state_early' else 'field' for r in schedule['selected_cases'])),
        'code_sha256':code_receipt(),'final_experiment_authorized':False})
    return schedule


def verify_passkey_plan(directory):
    from scripts.run_stage339_batches import inspect_schedule
    directory=external(directory);plan=e.read_json(directory/'platform_plan.json');config=checked_config(plan['configuration'])
    schedule,original,batches=inspect_schedule(directory/'schedule')
    expected,_,_,_=pk.make_schedule(original,seed=schedule['seed'],budget=schedule['case_budget'])
    e.require(plan=={'format':'stage54-passkey-plan-1','partition':'development','configuration':config,
        'configuration_sha256':c.digest(config),'seed':schedule['seed'],'schedule_sha256':c.file_hash(directory/'schedule/schedule.json'),
        'branch_allocation':dict(Counter('state' if r['kind']=='original_state_early' else 'field' for r in schedule['selected_cases'])),
        'code_sha256':code_receipt(),'final_experiment_authorized':False} and
        schedule['seed'] in config['seeds'] and schedule['case_budget']==config['fields']+config['states'] and
        all(schedule[k]==v for k,v in expected.items()),'Passkey plan differs from frozen source/config')
    return plan,schedule,batches


def run_passkey(plan_dir,serial,owned,firmware):
    """The established Passkey batch driver is still responsible for preflight,
    hardware, absolute candidate-phase timeout, and conservative stopping.
    The fixed lab passkey remains in operator environment, not a command arg.
    """
    e.require(owned and firmware,'owned ESP32 and Passkey firmware acknowledgement required')
    plan,_,_=verify_passkey_plan(plan_dir);serial=external(serial)
    e.require(serial.is_file(),'external serial capture missing')
    from scripts.run_stage339_batches import main
    # Existing executor enforces its environment policy; no hidden defaults.
    return main(['--schedule-dir',str(external(plan_dir)/'schedule'),'--mode','live','--evidence-mode','serial_file',
        '--device-events-file',str(serial),'--max-runtime-seconds',str(plan['configuration']['seconds']),
        '--ack-owned-device','--ack-unattended','--require-device-identity'])


def collect_jw(directory):
    directory=external(directory);plan=e.read_json(directory/'plan.json')
    # Stage 5.3 historical smoke is accepted without altering any prior source.
    with redirect_stdout(io.StringIO()):
        summary=review_jw(directory) if plan['format']==FORMAT else jw.review_run(directory)
    outcomes=e.read_rows(directory/'outcomes.jsonl');manifest=e.read_json(directory/'run_manifest.json')
    sources=e.read_json(directory/'sources.json')['sources'];mapping=e.read_rows(directory/'trace_mapping.jsonl')
    rows=[];map_rows=[]
    by_number={o['number']:o for o in outcomes}
    for x in mapping:
        number=int(x['execution_id'].rsplit(':',1)[1]);o=by_number[number]
        e.require(o['execution_id']==x['execution_id'] and o['exported'],'source mapping contradicts ledger')
        map_rows.append(dict(x,configuration=x['generator']+'_justworks',campaign_id=manifest['run_id'],seed=manifest['seed'],
                             end_offset_ns=o['campaign_end_offset_ns']))
    for generator in manifest['generators']:
        subset=[o for o in outcomes if o['generator']==generator]
        single=len(manifest['generators'])==1
        elapsed=summary['campaign_wall_elapsed_ns'] if single else None
        counts={k:v for k,v in summary['by_generator'][generator].items() if k!='by_branch'}
        case_rows=[{'execution_id':o.get('execution_id',manifest['run_id']+':'+str(o['number'])),
                    'started':o['started'],'end_offset_ns':o.get('campaign_end_offset_ns'),
                    'coverage':o.get('device_review')} for o in subset]
        covered=m.coverage_curve(case_rows,'sc',elapsed_ns=summary['campaign_wall_elapsed_ns'])
        wall_sum=sum(o.get('case_wall_elapsed_ns',0) for o in subset)
        rows.append({'configuration':generator+'_justworks','seed':manifest['seed'],'campaign_id':manifest['run_id'],
            'partition':'development','source_directory':str(directory),'source_type':'stage54_jw' if plan['format']==FORMAT else 'stage53_smoke',
            'run_status':summary['campaign_status'],'reference_status':summary['reference_status'],'counts':counts,
            'requested_case_budget':summary.get('requested_case_budget',counts['scheduled']),
            'rates':m.execution_rates(counts,elapsed_ns=elapsed,time_budget_seconds=summary.get('runtime_budget_seconds')),
            'sum_case_wall_seconds':wall_sum/1e9,'reference_elapsed_seconds':summary.get('reference_elapsed_ns',0)/1e9 if 'reference_elapsed_ns' in summary else None,
            'coverage':covered,'coverage_basis':'esp32_serial_lower_bound_no_inferred_edges',
            'coverage_clock_basis':'candidate_phase_start' if plan['format']==FORMAT else 'shared_smoke_start_including_reference',
            'generation':generation_metrics(directory/'generation'/generator,generator),
            'configuration_sha256':plan.get('configuration_sha256'),
            'final_comparison_authorized':False})
    return rows,sources,map_rows


def collect_passkey(plan_dir,batch_dir):
    """Only intact, complete bounded Passkey runs are imported here. Stopped
    runs remain on disk; do not infer an exact case ledger from a killed batch.
    No cross-mode evidence equivalence or per-case monotonic timestamp claimed.
    """
    from scripts.review_stage339_unattended import review as review_unattended
    from scripts.review_stage339_coverage import checked_host_trace
    from srcs.Oracle.adapters.campaign import read_campaign
    from srcs.Test_Seq_Generation.pairing_coverage_model import CoverageTracker
    plan,schedule,manifests=verify_passkey_plan(plan_dir)
    batch_dir=external(batch_dir);summary=e.read_json(batch_dir/'batch_summary.json')
    e.require(summary['kind']=='stage339_bounded_host_development' and
        summary['schedule_sha256']==plan['schedule_sha256'] and summary['experiment_seed']==plan['seed'] and
        summary['planned_cases']==schedule['case_budget'] and summary['time_limit_seconds']==plan['configuration']['seconds'] and
        summary['device_evidence_mode']=='serial_file' and summary['require_device_identity'] is True and
        summary['final_comparison_authorized'] is False,'Passkey batch receipt/config mismatch')
    e.require(summary['status']=='all_scheduled_batches_completed_under_selected_evidence_policy' and
        len(summary['runs'])==len(manifests)==summary['completed_batches']==summary['planned_batches'],
        'partial Passkey batch cannot be fully reconciled; preserve it; no complete-run import')
    e.require(m.nonnegative(summary['elapsed_seconds']),'invalid Passkey runtime')
    campaign_id='pk-'+c.file_hash(batch_dir/'batch_summary.json')[:24]
    sources=[];mapping=[];rows=[];linked=0
    seen=set()
    for index,(batch,receipt) in enumerate(zip(manifests,summary['runs']),1):
        log=batch_dir/f'batch_{index:03d}_PRIVATE.log'
        e.require(receipt['batch']==index and Path(receipt['manifest']).resolve()==batch.resolve() and
                  receipt['completed'] is True and receipt['returncode']==0 and not receipt['timed_out'] and
                  receipt['child_stdout_sha256']==c.file_hash(log),'Passkey batch output/manifest mismatch')
        names=[x.split('=',1)[1].strip() for x in log.read_text(errors='replace').splitlines() if x.startswith('CAMPAIGN_DIR=')]
        e.require(len(names)==1,'missing/ambiguous child campaign path')
        directory=external(receipt['campaign_dir']);e.require(directory==Path(names[0]).resolve() and directory not in seen,'reused/mismatched child campaign');seen.add(directory)
        review=review_unattended(directory);report=read_campaign(directory)
        snapshot=e.read_json(directory/'manifest_snapshot.json')
        e.require(snapshot['manifest_sha256']==c.file_hash(batch) and snapshot['manifest']==e.read_json(batch) and
            not review['stopped'] and review['evidence_mode']=='serial_file' and
            review['requested']==review['started']==review['host_pass']==review['device_identity_correlated'] and
            report['projected_traces']==review['requested'],'Passkey source cannot establish complete projected ledger')
        finals={ev['case_number']:ev for ev in e.read_rows(directory/'events.jsonl') if ev['status']=='host_pass_esp32_identity_correlated'}
        run_id=campaign_id+'-batch'+str(index)
        sources.append({'kind':'campaign','path':str(directory),'pairing':'passkey_entry','configuration':'passkey_entry',
                        'seed':plan['seed'],'run_id':run_id,'partition':'development'})
        for case in report['cases']:
            number=case['case_number'];ev=finals[number];result=Path(ev['probe_result_path']);record=e.read_json(result)
            tracker=CoverageTracker('sc_passkey')
            checked_host_trace(tracker,record,evidence_path=str(result)+'#sha256='+c.file_hash(result),host_mechanism=ev['host_review']['host_mechanism'])
            # No device state credited by identity correlation alone.
            coverage=tracker.report() if tracker.states else None
            case_id=f'{run_id}:{number}';execution_id=campaign_id+':'+str(len(rows)+1)
            rows.append({'execution_id':execution_id,'started':True,'end_offset_ns':None,'coverage':coverage})
            mapping.append({'case_id':case_id,'execution_id':execution_id,'generator':'bsfuzzer','configuration':'bsfuzzer_passkey',
                            'campaign_id':campaign_id,'seed':plan['seed'],'end_offset_ns':None,'branch':'state' if case['selected_case']['kind']=='original_state_early' else 'field',
                            'probe_sha256':case['probe_sha256']})
            linked+=1
    n=schedule['case_budget']
    e.require(linked==len(rows)==n==summary['verified_completed_cases']==summary['device_identity_correlated_cases'],'Passkey batch denominator mismatch')
    counts={'scheduled':n,'started':n,'completed':n,'not_started':0,'attempted':None,'not_attempted':None,
            'attempt_unknown':None,'device_identity_correlated':linked,'projected_traces':n}
    elapsed_ns=round(summary['elapsed_seconds']*1e9)
    one={'configuration':'bsfuzzer_passkey','seed':plan['seed'],'campaign_id':campaign_id,'partition':'development',
         'source_directory':str(batch_dir),'source_type':'stage339_complete_batches','run_status':'completed',
         'counts':counts,'reference_status':None,'requested_case_budget':n,
         'rates':m.execution_rates(counts,elapsed_ns=elapsed_ns,time_budget_seconds=summary['time_limit_seconds']),
         'sum_case_wall_seconds':None,'reference_elapsed_seconds':None,'coverage':m.coverage_curve(rows,'sc_passkey'),
         'coverage_basis':'strict_host_rx_lower_bound_with_separate_device_identity_correlation',
         'coverage_clock_basis':'no_monotonic_per_case_clock_in_legacy_batches','configuration_sha256':plan['configuration_sha256'],
         'generation':{'proposed':None,'eligible':schedule['candidate_count'],'generation_elapsed_seconds':None,
                       'generation_api_requests':None,'generation_cost_usd_estimate':None,'native_field_occurrences':schedule['original_field_occurrences_total'],
                       'native_state_occurrences':schedule['original_state_seeds_total'],'branch_allocation':plan['branch_allocation']},
         'final_comparison_authorized':False}
    return [one],sources,mapping


def write_csv(path,rows,fields):
    with Path(path).open('x',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(rows)


def aggregates(rows,config):
    requested=config['seeds'] if config is not None else list(SEEDS)
    by_config={};keys=set()
    for row in rows:
        key=(row['configuration'],row['seed']);e.require(key not in keys,'duplicate configuration/seed; do not pool reruns');keys.add(key)
        e.require(row['configuration'] in CONFIGS and row['seed'] in requested,'run outside collection configuration')
        if config is not None:
            e.require(row['configuration_sha256']==c.digest(config),'run not bound to supplied configuration')
    for name in CONFIGS:
        subset={r['seed']:r for r in rows if r['configuration']==name}
        stats={}
        for field in ('state_fraction','transition_fraction','mode_state_fraction','mode_transition_fraction','shared_state_fraction','shared_transition_fraction'):
            stats[field]=m.seed_stats({seed:subset[seed]['coverage'][field] if seed in subset and
                    subset[seed]['run_status']=='completed' and subset[seed]['coverage']['evidence_available'] else None for seed in requested})
        for field in ('completion_rate_scheduled','completed_per_second','time_budget_utilization'):
            stats[field]=m.seed_stats({seed:subset[seed]['rates'][field] if seed in subset else None for seed in requested})
        by_config[name]={'present_seeds':sorted(subset),'missing_seeds':sorted(set(requested)-set(subset)),
            'complete_seeds':sorted(s for s,r in subset.items() if r['run_status']=='completed'),
            'statistics':stats,'coverage_is_lower_bound':True}
    return by_config


def build_collection(jw_runs,passkey_pairs,config=None):
    config=checked_config(config) if config is not None else None
    rows=[];sources=[];mapping=[]
    for path in jw_runs:
        a,b,d=collect_jw(path);rows.extend(a);sources.extend(b);mapping.extend(d)
    for plan,run in passkey_pairs:
        a,b,d=collect_passkey(plan,run);rows.extend(a);sources.extend(b);mapping.extend(d)
    e.require(rows,'no campaign evidence provided')
    e.require(len({r['run_id'] for r in sources})==len(sources) and len({r['path'] for r in sources})==len(sources),'duplicate paired source')
    e.require(len({r['case_id'] for r in mapping})==len(mapping) and len({r['execution_id'] for r in mapping})==len(mapping),'duplicate trace/execution mapping')
    report={'format':'stage54-collection-1','partition':'development','configuration':config,'runs':rows,
        'aggregates':aggregates(rows,config),'paired_source_count':len(sources),'mapped_case_count':len(mapping),
        'comparison_authorized':False,'limitations':['No held-out promotion; synthetic fixtures are not real observations.',
            'Passkey coverage uses strict host evidence; Just Works uses device-event lower bounds. Do not interpret difference as method effect.',
            'Passkey partial batches need separate review; no guessed attempt count or per-case monotonic time.',
            'Stage53 mixed smoke times include reference; no per-generator campaign throughput from that smoke.'],
        'code_sha256':code_receipt()}
    return report,{'format':'paired-sources-1','sources':sources},mapping


def collect(jw_runs,passkey_pairs,out,config=None):
    jw_runs=[str(external(p)) for p in jw_runs];passkey_pairs=[[str(external(p)),str(external(r))] for p,r in passkey_pairs]
    report,sources,mapping=build_collection(jw_runs,passkey_pairs,config)
    out=gen.create_output(external(out))
    e.write_json(out/'report.json',report);e.write_json(out/'sources.json',sources);e.write_rows(out/'trace_mapping.jsonl',mapping)
    flat=[];curves=[]
    for r in report['runs']:
        base={k:r[k] for k in ('configuration','seed','campaign_id','run_status','requested_case_budget','coverage_basis')}
        flat.append(dict(base,**r['counts'],**r['rates'],**{k:r['coverage'][k] for k in ('covered_states','covered_transitions','denominator_states','denominator_transitions','state_fraction','transition_fraction','evidence_available')}))
        curves.extend(dict(base,**p) for p in r['coverage']['points'])
    write_csv(out/'campaigns.csv',flat,['configuration','seed','campaign_id','run_status','requested_case_budget','scheduled','started','attempted','completed','not_started','completion_rate_scheduled','elapsed_seconds','completed_per_second','time_budget_utilization','covered_states','denominator_states','state_fraction','covered_transitions','denominator_transitions','transition_fraction','evidence_available','coverage_basis'])
    write_csv(out/'coverage_growth.csv',curves,['configuration','seed','campaign_id','scheduled_index','started_so_far','execution_id','elapsed_seconds','evidence_available','covered_states','covered_transitions','state_fraction','transition_fraction','coverage_basis'])
    files={p.name:c.file_hash(p) for p in out.iterdir() if p.is_file()}
    e.write_json(out/'collection_manifest.json',{'format':'stage54-collection-manifest-1','jw_runs':jw_runs,'passkey_pairs':passkey_pairs,
        'configuration':config,'artifact_sha256':files,'partition':'development','final_experiment':False})
    return report


def verify_collection(directory):
    directory=external(directory);manifest=e.read_json(directory/'collection_manifest.json')
    e.require(manifest['format']=='stage54-collection-manifest-1' and manifest['partition']=='development' and manifest['final_experiment'] is False,'bad collection partition')
    e.require(set(manifest['artifact_sha256'])=={'report.json','sources.json','trace_mapping.jsonl','campaigns.csv','coverage_growth.csv'},'bad collection artifact inventory')
    for name,sha in manifest['artifact_sha256'].items():e.require(c.file_hash(jw.source_file(directory,name))==sha,'collection artifact changed: '+name)
    report,sources,mapping=build_collection(manifest['jw_runs'],manifest['passkey_pairs'],manifest['configuration'])
    e.require(report==e.read_json(directory/'report.json') and sources==e.read_json(directory/'sources.json') and mapping==e.read_rows(directory/'trace_mapping.jsonl'),'collection no longer reconstructs from execution evidence')
    return report,sources,mapping


def paired_inventory(collection):
    from Comparison.inputs import load_cases
    report,sources,mapping=verify_collection(collection)
    e.require(sources['sources'],'no exported traces to validate')
    cases=load_cases(Path(collection)/'sources.json')
    e.require({case['info']['case_id'] for case in cases}=={row['case_id'] for row in mapping},
              'paired source inventory differs from execution mapping')
    return report,cases,mapping


def score_collection(collection,run_dir,labels,out,price_table=None,mappings=None):
    from Comparison.metrics import score,group_metrics,efficiency,rates,VIEWS
    report,cases,mapping=paired_inventory(collection)
    run_dir=external(run_dir);out=external(out)
    manifest=e.read_json(run_dir/'run_manifest.json')
    e.require(manifest['source_config_sha256']==c.file_hash(Path(collection)/'sources.json') and
              manifest['partition']=='development','validation does not belong to this development collection')
    raw=e.read_rows(run_dir/'predictions.jsonl')
    e.require([r['case'] for r in raw]==[case['info'] for case in cases],'predictions do not match reviewed trace inventory')
    result=score(run_dir,external(labels),out,mappings_path=external(mappings) if mappings else None,
                 price_path=external(price_table) if price_table else None)
    joined=e.read_rows(out/'joined.jsonl');by_case={r['case_id']:r for r in mapping}
    e.require(len(joined)==len(by_case) and {r['case_id'] for r in joined}==set(by_case),'scored case set changed')
    extra={'partition':'development','final_evaluation':False,'metrics_by_generator_configuration':{},'fault_curves':[],
           'primary_accuracy_population':'common_evidence_labeled','source_collection_sha256':c.file_hash(Path(collection)/'collection_manifest.json')}
    for name in CONFIGS:
        subset=[r for r in joined if by_case[r['case_id']]['configuration']==name]
        if not subset:continue
        ids={r['case_id'] for r in subset}
        extra['metrics_by_generator_configuration'][name]=dict(group_metrics(subset),efficiency=efficiency([r for r in raw if r['case']['case_id'] in ids],rates(price_table)))
    for campaign in report['runs']:
        subset=[r for r in joined if by_case[r['case_id']]['campaign_id']==campaign['campaign_id'] and by_case[r['case_id']]['configuration']==campaign['configuration']]
        clock={r['case_id']:by_case[r['case_id']]['end_offset_ns'] for r in subset}
        elapsed=campaign['rates']['elapsed_seconds']
        elapsed_ns=None if elapsed is None else round(elapsed*1e9)
        # Passkey per-case clocks are unknown. Legacy mixed-smoke wall time is
        # not allocated to individual generators. No false discovery rate.
        extra['fault_curves'].append({'configuration':campaign['configuration'],'campaign_id':campaign['campaign_id'],'seed':campaign['seed'],
            'source_cases':len(subset),'eligible_binary_labels':sum(r['eligible'] and r['label'] in ('PASS','FAIL') for r in subset),
            'unresolved_or_excluded':sum(not r['eligible'] or r['label'] not in ('PASS','FAIL') for r in subset),
            'unexported_scheduled_cases':campaign['counts']['scheduled']-len(subset),
            'confirmed_observed':m.fault_curve(subset,clock,elapsed_ns=elapsed_ns),
            'by_validator':{v:m.fault_curve(subset,clock,validator=v,elapsed_ns=elapsed_ns) for v in VIEWS}})
    e.write_json(out/'campaign_analysis.json',extra)
    curve_rows=[]
    for run in extra['fault_curves']:
        for view,curve in [('confirmed_observed',run['confirmed_observed'])]+list(run['by_validator'].items()):
            for p in curve['points']:
                curve_rows.append(dict(configuration=run['configuration'],campaign_id=run['campaign_id'],seed=run['seed'],view=view,**p))
    write_csv(out/'fault_growth.csv',curve_rows,['configuration','campaign_id','seed','view','elapsed_seconds','fault_id','cumulative_timed_faults'])
    return result,extra


def figures(collection,out,score_dir=None):
    """Development-only plots. No statistical comparability claim or zero-fill."""
    report,_,_=verify_collection(collection)
    if score_dir is not None:
        score_dir=external(score_dir);analysis=e.read_json(score_dir/'campaign_analysis.json')
        e.require(analysis['source_collection_sha256']==c.file_hash(Path(collection)/'collection_manifest.json'),'score/collection mismatch')
    out=gen.create_output(external(out))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    for mode in ('state','transition'):
        for axis in ('scheduled_index','elapsed_seconds'):
            fig,ax=plt.subplots();plotted=False
            for r in report['runs']:
                pts=[p for p in r['coverage']['points'] if p[axis] is not None]
                if not pts or not r['coverage']['evidence_available'] or (axis=='elapsed_seconds' and not r['coverage']['time_curve_complete']):continue
                ax.step([0]+[p[axis] for p in pts],[0]+[p[mode+'_fraction'] for p in pts],where='post',label=f"{r['configuration']} / {r['seed']}")
                plotted=True
            if plotted:
                ax.set_xlabel('Scheduled case index' if axis=='scheduled_index' else 'Seconds from recorded campaign clock')
                ax.set_ylabel('Observed '+mode+' fraction of frozen union model');ax.set_ylim(0,1.02)
                ax.set_title('Development lower bounds — evidence policies differ');ax.legend(fontsize=7)
                fig.tight_layout();fig.savefig(out/f'{mode}_{axis}.png',dpi=150)
            plt.close(fig)
    if score_dir is not None:
        metrics=e.read_json(score_dir/'metrics.json')
        group=metrics['groups']['pooled_all']['common_evidence_labeled']['metrics']
        views=[v for v in ('oracle','llm') if group[v]['accuracy'] is not None]
        if views:
            fig,ax=plt.subplots();ax.bar(views,[group[v]['accuracy'] for v in views]);ax.set_ylim(0,1)
            ax.set_ylabel('Accuracy on common-evidence binary labels');ax.set_title('Development paired validation only');fig.tight_layout();fig.savefig(out/'validator_accuracy.png',dpi=150);plt.close(fig)
        for run in analysis['fault_curves']:
            fig,ax=plt.subplots();plotted=False
            for view,curve in run['by_validator'].items():
                if not curve['time_curve_complete']:continue
                points=curve['points'];ax.step([0]+[p['elapsed_seconds'] for p in points],[0]+[p['cumulative_timed_faults'] for p in points],where='post',label=view);plotted=True
            if plotted:
                ax.set_xlabel('Seconds from campaign start to case end');ax.set_ylabel('Distinct confirmed fault IDs flagged');ax.set_title('Development; independently confirmed IDs only');ax.legend();fig.tight_layout();fig.savefig(out/f"faults_{run['configuration']}_{run['seed']}.png",dpi=150)
            plt.close(fig)
    return out


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    def path(parser,name,**kwargs):parser.add_argument(name,type=Path,required=True,**kwargs)
    a=s.add_parser('init',help='create frozen development matrix/config');path(a,'--out');a.add_argument('--seeds',nargs='+',type=int,default=list(SEEDS));a.add_argument('--fields',type=int,required=True);a.add_argument('--states',type=int,required=True);a.add_argument('--seconds',type=int,required=True);a.add_argument('--generation-fields',type=int,required=True);a.add_argument('--generation-states',type=int,required=True);a.add_argument('--validation-api-requests',type=int,default=0)
    a=s.add_parser('generate',help='generate one configured seed/generator (explicit paid opt-in)');path(a,'--config');path(a,'--out');a.add_argument('--seed',type=int,required=True);a.add_argument('--generator',choices=c.GENERATORS,required=True);a.add_argument('--live',action='store_true')
    a=s.add_parser('plan-jw',help='seeded candidate schedule, no BLE/API');path(a,'--config');path(a,'--generation-root');path(a,'--out');a.add_argument('--seed',type=int,required=True);a.add_argument('--generator',choices=c.GENERATORS,required=True)
    a=s.add_parser('plan-passkey',help='existing guarded Passkey schedule, no BLE/API');path(a,'--config');path(a,'--original-plan');path(a,'--out');a.add_argument('--seed',type=int,required=True)
    a=s.add_parser('run-jw',help='owned-hardware budgeted JW development run');path(a,'--plan');path(a,'--out');path(a,'--serial-log');a.add_argument('--port',default='/dev/ttyACM0');a.add_argument('--ack-owned-esp32',action='store_true');a.add_argument('--ack-jw-firmware',action='store_true')
    a=s.add_parser('run-passkey',help='owned-hardware existing bounded Passkey driver');path(a,'--plan');path(a,'--serial-log');a.add_argument('--ack-owned-esp32',action='store_true');a.add_argument('--ack-passkey-firmware',action='store_true')
    a=s.add_parser('review-jw');path(a,'--run-dir')
    a=s.add_parser('collect',help='read-only reconstruction, metrics, paired source inventory');a.add_argument('--jw-run',type=Path,action='append',default=[]);a.add_argument('--passkey',type=Path,nargs=2,action='append',default=[],metavar=('PLAN','BATCH_RUN'));a.add_argument('--config',type=Path);path(a,'--out')
    a=s.add_parser('review-collection');path(a,'--collection')
    for name in ('prepare','labels','validate'):
        a=s.add_parser(name);path(a,'--collection');path(a,'--out')
        if name!='prepare':path(a,'--scopes')
        if name=='validate':
            g=a.add_mutually_exclusive_group(required=True);g.add_argument('--oracle-only',action='store_true');g.add_argument('--live',action='store_true');a.add_argument('--max-api-requests',type=int)
    a=s.add_parser('score');path(a,'--collection');path(a,'--run-dir');path(a,'--labels');path(a,'--out');a.add_argument('--price-table',type=Path);a.add_argument('--llm-mappings',type=Path)
    a=s.add_parser('figures');path(a,'--collection');path(a,'--out');a.add_argument('--score-dir',type=Path)
    a=s.add_parser('demo',help='existing full synthetic paired-pipeline test, no BLE/API');path(a,'--out')
    args=p.parse_args(argv)
    try:
        action=args.command
        if action=='init':
            config=checked_config({'format':'stage54-config-1','purpose':'development_pilot','seeds':args.seeds,
                'fields':args.fields,'states':args.states,'seconds':args.seconds,'generation_fields':args.generation_fields,
                'generation_states':args.generation_states,'validation_api_requests':args.validation_api_requests})
            out=gen.create_output(external(args.out));e.write_json(out/'config.json',config);e.write_json(out/'matrix.json',matrix(config));print('MATRIX PASS:',len(matrix(config)['runs']),'development run slots; no hardware/API')
        elif action=='generate':
            config=checked_config(e.read_json(args.config));e.require(args.seed in config['seeds'],'seed outside configured matrix')
            e.require(args.live==(args.generator=='direct_llm'),'only direct LLM requires explicit live opt-in')
            cmd=['--generator',args.generator,'--seed',str(args.seed),'--out',str(external(args.out))]
            if args.generator!='bsfuzzer':cmd+=['--field-count',str(config['generation_fields']),'--state-count',str(config['generation_states'])]
            if args.live:cmd+=['--live','--max-api-requests',str(int(config['generation_fields']>0)+int(config['generation_states']>0))]
            return gen.main(cmd)
        elif action=='plan-jw':
            plan=make_jw_plan(e.read_json(args.config),args.generator,args.seed,args.generation_root,args.out);print('PLAN PASS:',len(plan['schedule']),'scheduled;',plan['allocation'],'no BLE/API')
        elif action=='plan-passkey':
            schedule=plan_passkey(e.read_json(args.config),args.seed,args.original_plan,args.out);print('PLAN PASS:',schedule['case_budget'],'Passkey occurrences; no BLE/API')
        elif action=='run-jw':
            summary=run_jw(args.plan,args.out,args.serial_log,args.port,args.ack_owned_esp32,args.ack_jw_firmware);print(json.dumps(summary,indent=2));return 0 if summary['campaign_status']=='completed' else 2
        elif action=='run-passkey':return run_passkey(args.plan,args.serial_log,args.ack_owned_esp32,args.ack_passkey_firmware)
        elif action=='review-jw':print(json.dumps(review_jw(args.run_dir),indent=2));print('REVIEW PASS')
        elif action=='collect':
            report=collect(args.jw_run,args.passkey,args.out,e.read_json(args.config) if args.config else None);print('COLLECTION PASS:',len(report['runs']),'configuration/seed rows;',report['mapped_case_count'],'paired source cases; development only')
        elif action=='review-collection':
            report,_,_=verify_collection(args.collection);print('REVIEW PASS:',len(report['runs']),'rows;',report['mapped_case_count'],'mapped cases')
        elif action in ('prepare','labels','validate'):
            report,cases,_=paired_inventory(args.collection)
            from scripts.paired_validation import main as paired
            cmd=[{'prepare':'prepare','labels':'labels','validate':'run'}[action],'--sources',str(external(args.collection)/'sources.json'),'--out',str(external(args.out))]
            if action!='prepare':cmd+=['--scopes',str(external(args.scopes))]
            if action=='validate':
                if args.live:
                    limit=args.max_api_requests;config=report['configuration']
                    e.require(type(limit) is int and limit>0 and (config is None or limit<=config['validation_api_requests']),'explicit positive API allowance within configured budget required')
                    cmd+=['--live','--max-cases',str(len(cases)),'--max-api-requests',str(limit)]
                else:
                    e.require(args.max_api_requests is None,'API allowance not used in oracle-only mode');cmd+=['--oracle-only']
            return paired(cmd)
        elif action=='score':
            score_collection(args.collection,args.run_dir,args.labels,args.out,args.price_table,args.llm_mappings);print('SCORE PASS: development only; inspect metrics.json and campaign_analysis.json')
        elif action=='figures':print('FIGURES:',figures(args.collection,args.out,args.score_dir))
        elif action=='demo':
            from scripts.paired_validation import main as paired
            return paired(['demo','--out',str(external(args.out))])
        return 0
    except (ValueError,OSError,KeyError,TypeError,IndexError,RuntimeError,subprocess.SubprocessError,ImportError) as exc:
        print('STOP:',exc,file=sys.stderr);return 2
    except KeyboardInterrupt:
        print('STOP: interrupted; preserve all artifacts; never resume in place',file=sys.stderr);return 130


if __name__=='__main__':sys.exit(main())
