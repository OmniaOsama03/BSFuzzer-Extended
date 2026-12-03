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
import signal
import threading
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from stage339_experiment_planner import FIXED_SEEDS, MAX_BATCH, digest
from srcs.Send_Packet.passkey_run_policy import provider_from_environment
from stage339_esp32_evidence import beginning
from review_stage339_unattended import review as review_unattended


class Stage339BatchError(ValueError):pass


def bounded_child(command, log_path, *, deadline, cwd=ROOT, env=None,
                  grace_seconds=15.0, echo=True):
    """Execute a whole batch under an absolute monotonic deadline.

    A batch may contain multiple cases. If its deadline expires, interrupt the
    complete child process group, then kill it after the explicit grace period.
    Never treat a timed-out batch as completed. This does not restart a case or
    alter any packet, seed, response, or mutation. Ubuntu/Linux is required.
    """
    if os.name != 'posix':
        raise Stage339BatchError('Runtime enforcement requires POSIX process groups')
    remaining = deadline-time.monotonic()
    if remaining <= 0:
        return {'returncode': None, 'timed_out': True, 'started': False,
                'grace_seconds': grace_seconds}
    errors = []
    with Path(log_path).open('wb') as log:
        process = subprocess.Popen(command, cwd=cwd,
            env=os.environ.copy() if env is None else env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0, start_new_session=True)
        def stream():
            try:
                while True:
                    data=os.read(process.stdout.fileno(),4096)
                    if not data:break
                    log.write(data)
                    log.flush()
                    if echo:
                        sys.stdout.buffer.write(data)
                        sys.stdout.buffer.flush()
            except (OSError, ValueError) as exc:
                errors.append(str(exc))
        reader=threading.Thread(target=stream, daemon=True)
        reader.start()
        timed_out=False
        def signal_group(sig):
            try:os.killpg(process.pid,sig)
            except ProcessLookupError:pass
        try:
            try:
                process.wait(timeout=max(0.001,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out=True
                signal_group(signal.SIGINT)
                try:process.wait(timeout=grace_seconds)
                except subprocess.TimeoutExpired:
                    signal_group(signal.SIGKILL)
                    process.wait()
        except BaseException:
            signal_group(signal.SIGKILL)
            process.wait()
            raise
        finally:
            reader.join(timeout=2.0)
            if reader.is_alive():
                # The parent exited but a descendant may still hold stdout.
                # Never count this as successful complete batch execution.
                errors.append('batch output pipe was still open after child exited')
                signal_group(signal.SIGKILL)
                reader.join(timeout=2.0)
                if reader.is_alive():
                    errors.append('batch output pipe did not close after group kill')
            process.stdout.close()
        if errors:
            raise Stage339BatchError('Unable to capture complete child output: '+ '; '.join(errors))
        return {'returncode': process.returncode, 'timed_out': timed_out,
                'started': True, 'grace_seconds': grace_seconds}



def verified_batch_summary(log_path, *, expected_cases, evidence_mode,
                           require_device_identity=False):
    """Never count exit(0) alone as completed experimental evidence.

    Review the existing campaign's immutable manifest and per-case event
    accounting before crediting the batch. Identity evidence is optional ONLY
    when the operator explicitly leaves require_device_identity disabled.
    """
    lines=Path(log_path).read_bytes().decode('utf-8',errors='replace').splitlines()
    names=[x.split('=',1)[1].strip() for x in lines if x.startswith('CAMPAIGN_DIR=')]
    if len(names)!=1 or not names[0]:
        raise Stage339BatchError('Expected exactly one CAMPAIGN_DIR in child output')
    directory=Path(names[0]).expanduser().resolve()
    allowed=Path.home().resolve()/'bsfuzzer_verification'
    if allowed not in directory.parents:
        raise Stage339BatchError('Campaign directory outside expected private evidence root')
    evidence=review_unattended(directory)
    if evidence['evidence_mode']!=evidence_mode or evidence['requested']!=expected_cases:
        raise Stage339BatchError('Batch evidence mode/count differs from selected manifest')
    if evidence['stopped'] or evidence['not_started'] or evidence['started']!=expected_cases or evidence['host_pass']!=expected_cases:
        raise Stage339BatchError('Incomplete or stopped child campaign; no completion credit')
    if require_device_identity and evidence['device_identity_correlated']!=expected_cases:
        raise Stage339BatchError('Device identity unverified in strict evidence mode; no completion credit')
    return {'campaign_dir':str(directory), 'review_gate':evidence['gate'],
            'host_pass_cases':evidence['host_pass'],
            'device_identity_correlated_cases':evidence['device_identity_correlated'],
            'identity_unverified_cases':evidence['identity_unverified']}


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
    p.add_argument('--preflight-report',type=Path,
                   help='Exact Stage3.3.12 receipt; skip only redundant OUTER preflight after hash verification')
    p.add_argument('--require-device-identity',action='store_true',
                   help='Explicit strict mode: stop if any case lacks same-run ESP32 identity correlation')
    args=p.parse_args(argv)
    try:
        summary,plan,batches=inspect_schedule(args.schedule_dir)
        if type(args.max_runtime_seconds) is not int or not 1<=args.max_runtime_seconds<=18_000:
            raise Stage339BatchError('Explicit runtime must be 1..18000 seconds')
        if args.evidence_mode=='serial_file':
            if args.mode=='live':
                if args.device_events_file is None:
                    raise Stage339BatchError('Append-only shared device log required')
                beginning(args.device_events_file)
        elif args.device_events_file is not None:
            raise Stage339BatchError('Unused device log path supplied')
        if args.require_device_identity and args.evidence_mode!='serial_file':
            raise Stage339BatchError('--require-device-identity requires serial_file evidence')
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
    preflight_receipt=None
    if args.preflight_report is not None:
        try:
            from scripts.stage3312_preflight import validate_receipt
            preflight_receipt=validate_receipt(args.schedule_dir,args.preflight_report)
        except (OSError,ValueError,KeyError,TypeError) as exc:
            print('GATE: STOP / STALE OR INCOMPLETE FULL PREFLIGHT RECEIPT: '+str(exc),file=sys.stderr)
            return 2
    print('STAGE339 UNATTENDED DEVELOPMENT BATCH DRIVER')
    print('SCHEDULE_SEED=',summary['seed'],'CASE_BUDGET=',summary['case_budget'],
          'BATCHES=',len(batches),'EVIDENCE_MODE=',args.evidence_mode,flush=True)
    command_base=[sys.executable,str(ROOT/'srcs/ble_fuzzing.py'),
                  '--passkey-integrated']
    # An exact complete Stage3312 receipt avoids repeating the OUTER 38-batch
    # subprocess preflight. Each child still checks its cases on the real path.
    # Without a receipt, retain the original ALL-batch live preflight behavior.
    if preflight_receipt is not None:
        print('GATE: COMPLETE OFFLINE EXECUTOR PREFLIGHT RECEIPT HASH VERIFIED; '
              'NO BLE; ALL '+str(len(batches))+' BATCHES VERIFIED',flush=True)
    else:
        for batch in batches:
            plan_cmd=command_base+['--plan','--manifest',str(batch),'--plan-dir',str(plan),
                '--max-cases',str(len(json.loads(batch.read_text())['cases']))]
            try:
                result=subprocess.run(plan_cmd,cwd=ROOT,env=os.environ.copy(),
                                      capture_output=True,text=True,check=False,timeout=240)
            except subprocess.TimeoutExpired:
                print('GATE: STOP / OFFLINE PREFLIGHT TIMEOUT: '+batch.name,file=sys.stderr)
                return 2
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
         'final_comparison_authorized':False,
         'started_utc':datetime.now(timezone.utc).isoformat(),
         'final_equal_budget_comparison_verified':False,
         'require_device_identity':args.require_device_identity,
         'runtime_policy':'absolute_monotonic_deadline_including_running_child_no_hidden_retries',
         'time_limit_start':'after_all_offline_preflights',
         'preflight_source':'verified_stage3312_full_receipt' if preflight_receipt else 'fresh_outer_batch_preflight',
         'preflight_receipt_sha256':preflight_receipt['receipt_sha256'] if preflight_receipt else None,
         'schedule_sha256':digest(Path(args.schedule_dir)/'schedule.json'),
         'plan_summary_sha256':digest(plan/'summary.json'),
         'experiment_scope':'ESP32_sc_passkey_development_only',
         'mutation_selection_policy':'exact_original_seed_values; five_declared_scheduler_seeds; no_replacement',
         'unsupported_original_state_sequences':260,
         'authenticated_original_state_replay_authorized':0,
         'pairing_reference_model':summary['reference_model'],
         'source_fingerprint':preflight_receipt['frozen_inputs']['source_fingerprint'] if preflight_receipt else None,
         'dongle_port':os.environ.get('BSFUZZ_PORT'),
         'target_name':os.environ.get('BSFUZZ_TARGET_NAME'),
         'device_events_file':str(args.device_events_file.resolve()) if args.device_events_file else None}
    def save():
        run['elapsed_seconds']=round(time.monotonic()-started,3)
        run['recorded_utc']=datetime.now(timezone.utc).isoformat()
        run['verified_completed_cases']=sum(r.get('host_pass_cases',0) for r in run['runs'] if r.get('completed'))
        run['device_identity_correlated_cases']=sum(r.get('device_identity_correlated_cases',0) for r in run['runs'] if r.get('completed'))
        run['identity_unverified_cases']=sum(r.get('identity_unverified_cases',0) for r in run['runs'] if r.get('completed'))
        # Atomic summary replacement: an interruption never turns partially
        # written JSON into an apparently valid completed run.
        target=output/'batch_summary.json'
        temporary=output/'batch_summary.json.tmp'
        with temporary.open('w') as f:
            json.dump(run,f,indent=2)
            f.write('\n');f.flush();os.fsync(f.fileno())
        temporary.replace(target)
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
        # Deadline applies INSIDE every batch, not just between batches.
        # No automatic replay, no partial-batch success, no fabricated case count.
        child_log=output/f'batch_{index:03d}_PRIVATE.log'
        try:
            result=bounded_child(cmd,child_log,
                                 deadline=started+args.max_runtime_seconds)
        except KeyboardInterrupt:
            run['runs'].append({'batch':index,'manifest':str(batch),
                                'returncode':None,'completed':False,
                                'execution_error':'operator_interrupt'})
            run['status']='operator_interrupted_during_batch';save()
            print('GATE: INTERRUPTED; later batches NOT STARTED; BATCH_SUMMARY='+str(output/'batch_summary.json'))
            return 130
        except (OSError,Stage339BatchError) as exc:
            run['runs'].append({'batch':index,'manifest':str(batch),
                                'returncode':None,'execution_error':str(exc),
                                'completed':False})
            run['status']='stopped_on_batch_execution_error';save()
            print('GATE: STOP; batch execution/capture error; BATCH_SUMMARY='+str(output/'batch_summary.json'))
            return 2
        row={'batch':index,'manifest':str(batch),**result,'completed':False,
             'child_stdout_sha256':digest(child_log) if child_log.is_file() else None}
        run['runs'].append(row)
        if result['timed_out']:
            run['status']='time_budget_reached_during_batch';save()
            print('GATE: TIME LIMIT; partial batch NOT credited; BATCH_SUMMARY='+str(output/'batch_summary.json'))
            return 3
        if result['returncode']!=0:
            run['status']='stopped_on_batch_failure';save()
            print('GATE: STOP; no later batches run; BATCH_SUMMARY='+str(output/'batch_summary.json'))
            return 2
        try:
            reviewed=verified_batch_summary(child_log, expected_cases=count,
                          evidence_mode=args.evidence_mode,
                          require_device_identity=args.require_device_identity)
        except (OSError,ValueError,TypeError,KeyError) as exc:
            row['evidence_error']=str(exc)
            run['status']='stopped_on_unverified_batch_evidence';save()
            print('GATE: STOP; child success not supported by case records; BATCH_SUMMARY='+str(output/'batch_summary.json'))
            return 2
        row.update(reviewed)
        row['completed']=True
        run['completed_batches']+=1
        save()
    else:
        run['status']='all_scheduled_batches_completed_under_selected_evidence_policy'
    save()
    print('BATCH_SUMMARY='+str(output/'batch_summary.json'))
    print('No BLE spec verdict, RF delivery, equal baseline budget or final coverage claimed.')
    return 0 if run['status']=='all_scheduled_batches_completed_under_selected_evidence_policy' else 3

if __name__=='__main__':sys.exit(main())
