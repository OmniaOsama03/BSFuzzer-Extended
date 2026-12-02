#!/usr/bin/env python3
"""Opt-in bounded unattended DEVELOPMENT runs using existing Fuzz_Session loop.

No manual passkey/event entry. Exact frozen schedule, original mutations only,
zero hidden retries and no fabricated device/coverage verdicts. A serial-file
capture is preferred; host_only is explicitly NOT final device evidence.

This driver *does not* implement a BLE baseline, deterministic validator, or
experimental time-budget equalization; those must be reviewed separately.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from stage339_experiment_planner import FIXED_SEEDS, MAX_BATCH, digest
from srcs.Send_Packet.passkey_run_policy import provider_from_environment
from stage339_esp32_evidence import beginning


class Stage339BatchError(ValueError):pass


def inspect_schedule(directory):
    directory=Path(directory).expanduser().resolve()
    schedule=json.loads((directory/'schedule.json').read_text())
    if schedule.get('seed') not in FIXED_SEEDS or \
       type(schedule.get('case_budget')) is not int or schedule['case_budget'] < 1:
        raise Stage339BatchError('Unreviewed/invalid seed or case budget')
    if schedule.get('final_comparative_coverage')!='NOT_YET_AUTHORIZED' or \
       schedule.get('authenticated_state_replay_authorized_count')!=0:
        raise Stage339BatchError('Unrecognized authorization policy')
    planned=[]
    files=schedule.get('manifest_sha256')
    if type(files) is not dict or len(files)!=schedule['batch_count']:
        raise Stage339BatchError('Missing manifest integrity record')
    for name,expected in sorted(files.items()):
        path=directory/name
        if path.parent!=directory or digest(path)!=expected:
            raise Stage339BatchError('Manifest changed or escaped schedule folder')
        data=json.loads(path.read_text())
        if data.get('schema_version')!=2 or not 1<=len(data.get('cases',[]))<=MAX_BATCH:
            raise Stage339BatchError('Incorrect manifest schema/size')
        planned.extend(data['cases'])
    if planned!=schedule['selected_cases'] or len(planned)!=schedule['case_budget']:
        raise Stage339BatchError('Manifest order/count mismatch with frozen schedule')
    plan=Path(schedule['plan_dir']).resolve()
    if digest(plan/'summary.json') != schedule['sources']['plan_summary_sha256']:
        raise Stage339BatchError('Original review plan changed')
    if digest(ROOT/'srcs/Test_Seq_Generation/pairing_coverage_model.py') != schedule['sources']['reference_model_sha256']:
        raise Stage339BatchError('Frozen reference model changed after schedule creation')
    if digest(ROOT/'scripts/stage339_experiment_planner.py') != schedule['sources']['stage339_scheduler_sha256']:
        raise Stage339BatchError('Deterministic planner changed after schedule creation')
    return schedule,plan,[(directory/n) for n in sorted(files)]


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--schedule-dir',required=True,type=Path)
    p.add_argument('--mode',choices=('plan','live'),required=True)
    p.add_argument('--evidence-mode',choices=('host_only','serial_file'),required=True)
    p.add_argument('--device-events-file',type=Path)
    p.add_argument('--max-runtime-seconds',required=True,type=int)
    p.add_argument('--ack-owned-device',action='store_true')
    p.add_argument('--ack-unattended',action='store_true')
    args=p.parse_args(argv)
    try:
        summary,plan,batches=inspect_schedule(args.schedule_dir)
        if type(args.max_runtime_seconds) is not int or not 1<=args.max_runtime_seconds<=18_000:
            raise Stage339BatchError('Explicit runtime must be 1..18000 seconds')
        if args.evidence_mode=='serial_file':
            if args.device_events_file is None:
                raise Stage339BatchError('Append-only shared device log required')
            beginning(args.device_events_file)
        elif args.device_events_file is not None:
            raise Stage339BatchError('Unused device log path supplied')
        if args.mode=='live':
            if not args.ack_owned_device or not args.ack_unattended:
                raise Stage339BatchError('Live operation requires BOTH acknowledgements')
            if provider_from_environment() is None:
                raise Stage339BatchError('Unattended fixed passkey fixture missing')
            needed={'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6',
                    'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
            for k,v in needed.items():
                if os.environ.get(k)!=v:raise Stage339BatchError('Missing expected '+k)
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print('GATE: STOP BEFORE BLE: '+str(exc),file=sys.stderr)
        return 2
    print('STAGE339 UNATTENDED DEVELOPMENT BATCH DRIVER')
    print('SCHEDULE_SEED=',summary['seed'],'CASE_BUDGET=',summary['case_budget'],
          'BATCHES=',len(batches),'EVIDENCE_MODE=',args.evidence_mode,flush=True)
    command_base=[sys.executable,str(ROOT/'srcs/ble_fuzzing.py'),
                  '--passkey-integrated']
    # Preflight ALL scheduled batches before the first transmit. Never quietly
    # exclude a failed batch or refill the budget with another mutation.
    for batch in batches:
        plan_cmd=command_base+['--plan','--manifest',str(batch),'--plan-dir',str(plan),
            '--max-cases',str(len(json.loads(batch.read_text())['cases']))]
        result=subprocess.run(plan_cmd,cwd=ROOT,env=os.environ.copy(),
                              capture_output=True,text=True,check=False)
        if result.returncode!=0 or 'GATE: READY OFFLINE' not in result.stdout:
            print('GATE: STOP / OFFLINE BATCH PREFLIGHT FAILED: '+batch.name,file=sys.stderr)
            print(result.stdout[-1000:],file=sys.stderr)
            print(result.stderr[-500:],file=sys.stderr)
            return 2
    print('GATE: ALL '+str(len(batches))+' BATCHES PREFLIGHTED; NO BLE',flush=True)
    if args.mode=='plan':return 0
    started=time.monotonic()
    os.umask(0o077)
    output=Path.home()/'bsfuzzer_verification'/('stage339_batches_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    output.mkdir(parents=True,exist_ok=False,mode=0o700)
    run={'kind':'stage339_bounded_host_development','planned_batches':len(batches),
         'completed_batches':0,'planned_cases':summary['case_budget'],
         'experiment_seed':summary['seed'],'time_limit_seconds':args.max_runtime_seconds,
         'runs':[],'status':'running','device_evidence_mode':args.evidence_mode,
         'final_comparison_authorized':False}
    def save():
        run['elapsed_seconds']=round(time.monotonic()-started,3)
        (output/'batch_summary.json').write_text(json.dumps(run,indent=2)+'\n')
    save();print('RUN_DIR='+str(output),flush=True)
    for index,batch in enumerate(batches,1):
        elapsed=time.monotonic()-started
        if elapsed>=args.max_runtime_seconds:
            run['status']='time_budget_reached_before_next_batch';break
        count=len(json.loads(batch.read_text())['cases'])
        cmd=command_base+['--live','--ack-live-campaign','--unattended',
                          '--evidence-mode',args.evidence_mode,'--manifest',str(batch),
                          '--plan-dir',str(plan),'--max-cases',str(count)]
        if count>1:cmd.append('--ack-multiple-cases')
        if args.device_events_file:
            cmd+=['--device-events-file',str(args.device_events_file.resolve())]
        print('BATCH '+str(index)+'/'+str(len(batches))+' START; '+str(count)+' cases',flush=True)
        with (output/f'batch_{index:03d}_PRIVATE.log').open('wb') as log:
            process=subprocess.Popen(cmd,cwd=ROOT,env=os.environ.copy(),
                                     stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT,bufsize=0)
            # Do NOT silently time-limit an individual probe to arbitrary lower
            # than its existing 240s timeout; reserve enough time for full batch.
            try:
                while True:
                    chunk=process.stdout.read(4096)
                    if not chunk:break
                    log.write(chunk);log.flush()
                    sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
            except BaseException:
                process.terminate()
                try:process.wait(timeout=15)
                except subprocess.TimeoutExpired:process.kill();process.wait()
                raise
            finally:process.stdout.close()
            code=process.wait()
        run['runs'].append({'batch':index,'manifest':str(batch),'returncode':code})
        if code!=0:
            run['status']='stopped_on_batch_failure';save()
            print('GATE: STOP; no later batches run; BATCH_SUMMARY='+str(output/'batch_summary.json'))
            return 2
        run['completed_batches']+=1
        save()
    else:
        run['status']='all_scheduled_batches_executed_host_only'
    save()
    print('BATCH_SUMMARY='+str(output/'batch_summary.json'))
    print('No BLE spec verdict, RF delivery, equal baseline budget or final coverage claimed.')
    return 0 if run['status']=='all_scheduled_batches_executed_host_only' else 3

if __name__=='__main__':sys.exit(main())
