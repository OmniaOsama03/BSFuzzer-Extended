#!/usr/bin/env python3
"""Frozen experiment orchestration on the existing Stage 5.4 components.

No new mutation logic. One owned lab DUT. Historical Stage 5.4 artifacts are
not promoted. A heldout design is prospective; RQ2 parity is NOT asserted.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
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

from scripts import stage54_platform as p
from scripts import stage53_execute as jw, stage5_generate as gen
from scripts import stage339_experiment_planner as pk
from scripts import review_stage339_justworks_esp32 as serial
from scripts.run_stage339_batches import bounded_child, verified_batch_summary
from srcs.Generation import candidates as c, execution as e
from srcs.Comparison import campaign_metrics as m
from srcs.Test_Seq_Generation.pairing_coverage_model import CoverageTracker

# Stage 5.6 (supplementary, disclosed): Passkey early-state sequences continue past a
# non-definitive response and record a peer-terminated partial path as a case
# outcome, mirroring the Just Works runner. The frozen Stage 5.5 behaviour is
# 'stop_on_inconclusive'. See scripts/run_stage337_state.py.
STATE_PROBE_POLICY='continue_record_partial'

ROOT=p.ROOT


def code_receipt():
    paths=[Path(__file__), ROOT/'scripts/run_stage32_full_pairing.py',
           ROOT/'scripts/run_stage338_integrated.py', ROOT/'srcs/Test_Seq_Generation/SemFuzz.py',
           ROOT/'srcs/Send_Packet/passkey_run_policy.py', ROOT/'srcs/Comparison/pilot_usage.py',
           ROOT/'srcs/Comparison/scope_audit.py', ROOT/'config/semfuzz_config.json',
           ROOT/'srcs/Bug_Verification/Validation.py']
    paths.extend(sorted((ROOT/'rules/approved').glob('*.json')))
    paths.extend(sorted((ROOT/'rules/reviewed').rglob('*.json')))
    return {**p.code_receipt(), **jw.code_hashes(), **{str(x.relative_to(ROOT)):c.file_hash(x) for x in paths}}


def design_document(config, partition, generation_budget, development_inventories, setup):
    p.checked_config(config)
    e.require(partition in ('development','heldout'), 'unknown partition')
    e.require(type(generation_budget) is int and generation_budget>=0,'invalid generation request budget')
    e.require(type(setup) is dict and set(setup)=={'hardware','jw_firmware','passkey_firmware','reset_bond_policy','reviewer'},'setup fields missing')
    e.require(all(isinstance(x,str) and x.strip() for x in setup.values()),'setup requires explicit descriptions')
    if partition=='heldout':
        e.require(set(config['seeds'])==set(p.SEEDS),'heldout design requires all five fixed seeds')
        e.require(development_inventories,'heldout design requires complete prior development inventories')
        e.require(all(len(setup[k])==64 and all(x in '0123456789abcdef' for x in setup[k]) for k in ('jw_firmware','passkey_firmware')),'record actual firmware SHA256 values')
        e.require(generation_budget >= len(config['seeds'])*(int(config['generation_fields']>0)+int(config['generation_states']>0)), 'generation API allowance below configured requested runs')
        e.require(config['validation_api_requests']>0,'heldout design needs positive validation budget')
    inventories={}
    for path in development_inventories:
        path=p.external(path)
        e.require(str(path) not in inventories,'duplicate development inventory')
        rows=e.read_rows(path)
        e.require(rows and all(r.get('partition')=='development' and isinstance(r.get('raw_identity_sha256'),str) and r.get('source_path') and type(r.get('source_number')) is int for r in rows),'invalid development trace inventory')
        inventories[str(path)]=c.file_hash(path)
    return {'format':'stage55-design-1','configuration':config,'partition':partition,
            'generation_api_requests':generation_budget,'development_inventories':inventories,
            'setup':setup,'code_sha256':code_receipt(),
            'rq2_comparability_authorized':False,
            'heldout_policy':'new dispatches only; supplied prior trace inventories must be complete; no retrospective promotion'}


def init(root, config, partition, generation_budget, inventories, setup):
    document=design_document(config,partition,generation_budget,inventories,setup)
    root=gen.create_output(p.external(root))
    document['design_id']=uuid.uuid4().hex
    document['created_utc']=e.utc()
    e.write_json(root/'design.json',document)
    e.write_json(root/'config.json',config)
    e.write_json(root/'matrix.json',p.matrix(config))
    for name in ('generation','plans','runs','reservations','validation'):(root/name).mkdir()
    return root


def design(root):
    root=p.external(root);d=e.read_json(root/'design.json')
    expected=design_document(d['configuration'],d['partition'],d['generation_api_requests'],d['development_inventories'],d['setup'])
    e.require(all(d[k]==v for k,v in expected.items()) and e.read_json(root/'config.json')==d['configuration'] and e.read_json(root/'matrix.json')==p.matrix(d['configuration']),'design/configuration/source fingerprint changed')
    e.require(set(d)==set(expected)|{'design_id','created_utc'},'invalid design metadata')
    return root,d


@contextmanager
def exclusive(root):
    # POSIX lock is released on process exit. Reservations are immutable and
    # conservatively charged in full even if a process dies before reporting.
    with (root/'.experiment.lock').open('a') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('another experiment action is running') from None
        try:yield
        finally:fcntl.flock(f,fcntl.LOCK_UN)


def budget_status(root,d):
    totals={'generation':d['generation_api_requests'],'validation':d['configuration']['validation_api_requests']}
    charged=Counter();seen=set()
    for file in sorted((root/'reservations').glob('*.json')):
        r=e.read_json(file)
        e.require(set(r)=={'design_sha256','kind','operation','reserved_requests','created_utc'} and r['design_sha256']==c.file_hash(root/'design.json') and r['kind'] in totals and type(r['reserved_requests']) is int and r['reserved_requests']>0 and r['operation'] not in seen,'invalid/duplicate API reservation')
        seen.add(r['operation']);charged[r['kind']]+=r['reserved_requests']
    e.require(all(charged[k]<=v for k,v in totals.items()),'global API budget exceeded')
    return {k:{'limit':v,'reserved':charged[k],'remaining':v-charged[k]} for k,v in totals.items()}


def reserve(root,d,kind,operation,requests):
    e.require(type(requests) is int and requests>0 and kind in ('generation','validation'),'invalid request reservation')
    e.require(requests<=budget_status(root,d)[kind]['remaining'],'experiment-wide API allowance exhausted')
    path=root/'reservations'/(c.digest([kind,operation])+'.json')
    e.write_json(path,{'design_sha256':c.file_hash(root/'design.json'),'kind':kind,'operation':operation,'reserved_requests':requests,'created_utc':e.utc()})
    with path.open('rb') as stream:os.fsync(stream.fileno())
    fd=os.open(path.parent,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return path


def slot(d,name,seed):
    e.require(name in p.CONFIGS and type(seed) is int and seed in d['configuration']['seeds'],'slot outside frozen design')
    return f'{name}_{seed}'


def generation(root,d,generator,seed,*,reuse=None,live=False):
    e.require(generator in c.GENERATORS and seed in d['configuration']['seeds'],'invalid generation slot')
    e.require(not (root/'frozen_plans.json').exists(),'generation frozen')
    dest=root/'generation'/str(seed)/jw.SOURCE_DIRS[generator]
    dest.parent.mkdir(exist_ok=True)
    e.require(not dest.exists(),'generation slot already exists')
    if reuse is not None:
        e.require(d['partition']=='development' and not live,'only development can reuse generation artifacts')
        source=p.external(reuse)/jw.SOURCE_DIRS[generator]
        jw.load_generation(source,generator);shutil.copytree(source,dest)
    else:
        e.require(live==(generator=='direct_llm'),'direct generation requires explicit paid opt-in')
        cfg=d['configuration']
        cmd=['--generator',generator,'--seed',str(seed),'--out',str(dest)]
        if generator!='bsfuzzer':cmd+=['--field-count',str(cfg['generation_fields']),'--state-count',str(cfg['generation_states'])]
        if live:
            n=int(cfg['generation_fields']>0)+int(cfg['generation_states']>0)
            reserve(root,d,'generation',f'{generator}:{seed}',n)
            cmd+=['--live','--max-api-requests',str(n)]
        e.require(gen.main(cmd)==0,'generation stopped; preserve files and reservation')
    rows,receipt=jw.load_generation(dest,generator)
    e.require(receipt['seed']==seed,'generation seed differs')
    e.write_json(dest.parent/(jw.SOURCE_DIRS[generator]+'.receipt.json'),{'design_sha256':c.file_hash(root/'design.json'),'partition':d['partition'],'generator':generator,'seed':seed,'summary_sha256':c.file_hash(dest/'summary.json'),'reused':reuse is not None,'created_utc':e.utc()})
    return dest


def select_passkey(fields,states,seed,field_count,state_count):
    result=[];allocation={}
    for branch,items,n in (('field',fields,field_count),('state',states,state_count)):
        e.require(type(n) is int and n>=0,'invalid branch allocation')
        items=list(items);e.require(len({c.digest(x) for x in items})==len(items),'duplicate native occurrence identity')
        random.Random(int(c.digest([seed,'bsfuzzer_passkey',branch,'stage55-select-1']),16)).shuffle(items)
        selected=items[:n];result.extend(selected)
        allocation[branch]={'requested':n,'eligible':len(items),'scheduled':len(selected),'unfilled':n-len(selected)}
    random.Random(int(c.digest([seed,'bsfuzzer_passkey','stage55-order-1']),16)).shuffle(result)
    return result,allocation


def pk_document(config,seed,original):
    p.checked_config(config);e.require(seed in config['seeds'],'seed outside config')
    original=p.external(original)
    from unittest.mock import patch
    with patch.dict(os.environ, {'BSFUZZ_XML_PATH':str(gen.XML),'BSFUZZ_XML_SHA256':gen.XML_SHA}):
        summary,fields,state_audit,ready_fields,ready_states=pk.planned_catalog(original)
    chosen,allocation=select_passkey(ready_fields,ready_states,seed,config['fields'],config['states'])
    e.require(chosen,'no eligible Passkey occurrences')
    return {'format':'stage55-passkey-plan-1','configuration':config,'seed':seed,
            'original_plan':str(original),'source_summary_sha256':c.file_hash(original/'summary.json'),
            'catalog_sha256':c.digest([fields,state_audit,ready_fields,ready_states]),
            'allocation':allocation,'selected':chosen,'code_sha256':code_receipt()}


def plan_pk(config,seed,original,out):
    doc=pk_document(config,seed,original);out=gen.create_output(p.external(out))
    for number,item in enumerate(doc['selected'],1):
        e.write_json(out/f'case_{number:03d}.json',{'schema_version':2,'cases':[item]})
    e.write_json(out/'plan.json',doc)
    return doc


def verify_pk(plan):
    plan=p.external(plan);doc=e.read_json(plan/'plan.json')
    e.require(doc==pk_document(doc['configuration'],doc['seed'],doc['original_plan']),'Passkey plan changed')
    expected={'plan.json'}
    for number,item in enumerate(doc['selected'],1):
        name=f'case_{number:03d}.json';expected.add(name)
        e.require(e.read_json(plan/name)=={'schema_version':2,'cases':[item]},'single-case manifest changed')
    e.require({x.name for x in plan.iterdir()}==expected,'unexpected plan files')
    return doc


def common_device(log,central,mode):
    """Same four directly observable application states in both modes.

    No intermediate states or edges inferred. A connection is not a negotiated
    pairing method; authentication flags are not a full cryptographic trace.
    """
    e.require(mode in ('sc','sc_passkey') and isinstance(central,str) and e.MAC.fullmatch(central),'invalid device correlation')
    raw=Path(log).read_bytes();lines=raw.decode('utf-8','replace').splitlines();central=central.lower()
    starts=[i for i,line in enumerate(lines) if (hit:=serial.CONNECTED.search(line)) and hit.group(1).lower()==central]
    e.require(len(starts)==1,'expected exactly one same-central connection')
    begin=starts[0];end=next((i for i in range(begin+1,len(lines)) if serial.CONNECTED.search(lines[i])),len(lines))
    section=lines[begin:end]
    disconnect=[i for i,line in enumerate(section) if (hit:=serial.DISCONNECT.search(line)) and hit.group(1).lower()==central]
    e.require(len(disconnect)<=1,'ambiguous disconnect')
    if disconnect:section=section[:disconnect[0]+1]
    auth=[i for i,line in enumerate(section) if (hit:=serial.AUTH.search(line)) and hit.group(1).lower()==central]
    foreign_auth=[line for line in section if (hit:=serial.AUTH.search(line)) and hit.group(1).lower()!=central]
    e.require(not foreign_auth,'foreign authentication callback in connection window')
    success=[(i,hit.group(1)) for i,line in enumerate(section) if (hit:=serial.SUCCESS.search(line))]
    failure=[i for i,line in enumerate(section) if serial.FAIL.search(line)]
    e.require(len(success)+len(failure)<=1,'ambiguous pairing result')
    if success or failure:
        index=success[0][0] if success else failure[0]
        e.require(any(i<index for i in auth),'pairing result without same-central callback')
    if success:
        allowed=serial.JW_AUTH if mode=='sc' else {'ESP_LE_AUTH_REQ_SC_MITM_BOND','ESP_LE_AUTH_REQ_SC_MITM'}
        e.require(success[0][1] in allowed,'authentication mode differs from selected firmware policy')
    if mode=='sc':e.require(not any(serial.PASSKEY.search(line) for line in section),'Passkey event in JW window')
    tracker=CoverageTracker(mode);artifact=str(log)+'#sha256='+c.file_hash(log)
    for state,present in (('connected',True),('disconnected',bool(disconnect)),('device_auth_success',bool(success)),('pairing_failed',bool(failure))):
        if present:tracker.credit(state,source='esp32_serial',artifact=artifact,observed=True)
    return dict(tracker.report(),device_result='SUCCESS' if success else 'PAIRING_FAILED' if failure else 'INCOMPLETE',central=central)


def bounded(command,log,deadline,env):
    try:return bounded_child(command,log,deadline=deadline,env=env,echo=False)
    except KeyboardInterrupt:return {'returncode':None,'timed_out':False,'started':None,'error':'operator_interrupt'}
    except (ValueError,OSError) as exc:return {'returncode':None,'timed_out':False,'started':None,'error':type(exc).__name__}


def extract_path(log,prefix):
    paths=[line[len(prefix):].strip() for line in Path(log).read_text(errors='replace').splitlines() if line.startswith(prefix)]
    e.require(len(paths)==1 and paths[0],'missing/ambiguous child evidence path')
    path=p.external(paths[0]);e.require(Path.home().resolve()/'bsfuzzer_verification' in path.parents,'child evidence outside lab directory')
    return path


def reference_review(directory,process):
    e.require(process['returncode']==0 and not process['timed_out'],'Passkey reference child failed')
    result=extract_path(directory/'host.log','HOST_RESULT=')
    data=e.read_json(result)
    e.require(data['status']=='host_complete_device_unverified' and data['rounds_verified']==20 and data['responder_dhkey_verified'] is True and data['encryption_verified'] is True and data['phase3_host_observed'] is True,'Passkey reference milestones incomplete')
    report=common_device(directory/'esp32_complete_lines.log',data['central_address_for_esp32_correlation'],'sc_passkey')
    e.require(report['device_result']=='SUCCESS','reference lacks same-case device success')
    return {'host_result':str(result),'host_result_sha256':c.file_hash(result),'device':report}


def inspect_pk_case(directory,manifest,process):
    from scripts.review_stage339_unattended import review
    from scripts.review_stage339_coverage import checked_host_trace
    from srcs.Oracle.adapters.campaign import read_campaign
    out={'status':'stopped','attempted':False if process['started'] is False else None,'inner_started':None,'device_identity':None,
         'source':None,'probe_sha256':None,'coverage':None,'native_host_coverage':None,'reason':None,'child_artifacts':None}
    try:
        child=extract_path(directory/'host.log','CAMPAIGN_DIR=')
        snap=e.read_json(child/'manifest_snapshot.json')
        e.require(snap['manifest']==e.read_json(manifest) and snap['manifest_sha256']==c.file_hash(manifest),'child manifest differs')
        events=e.read_rows(child/'events.jsonl')
        e.require(all(x['case_number']==1 and x['selected_case']==snap['manifest']['cases'][0] for x in events),'child event identity differs')
        out['inner_started']=any(x['status']=='started' for x in events)
        out['child_artifacts']={'directory':str(child),'manifest_sha256':c.file_hash(child/'manifest_snapshot.json'),'events_sha256':c.file_hash(child/'events.jsonl')}
        if (child/'summary.json').is_file():out['child_artifacts']['summary_sha256']=c.file_hash(child/'summary.json')
        if process['returncode']!=0 or process['timed_out']:
            # An incomplete probe may have sent a packet. Do not assume either.
            raise ValueError('child did not complete; attempt unknown unless verified')
        # Stage 5.6: like Just Works, a host-passed case without a correlated ESP32
        # serial line is recorded (device identity unverified), not a campaign stop.
        checked=verified_batch_summary(directory/'host.log',expected_cases=1,evidence_mode='serial_file',require_device_identity=False)
        e.require(Path(checked['campaign_dir'])==child,'child identity differs')
        reviewed=review(child);report=read_campaign(child)
        e.require(reviewed['started']==reviewed['host_pass']==1 and reviewed['device_identity_correlated']+reviewed['identity_unverified']==1 and report['projected_traces']==1,'one complete projected case required')
        event=next(x for x in events if x['status'] in ('host_pass_esp32_identity_correlated','host_pass_identity_unverified'))
        out['device_identity']='correlated' if event['status']=='host_pass_esp32_identity_correlated' else 'unverified'
        result=Path(event['probe_result_path']);data=e.read_json(result)
        e.require(c.file_hash(result)==event['probe_result_sha256']==report['cases'][0]['probe_sha256'],'probe hash mismatch')
        tracker=CoverageTracker('sc_passkey')
        checked_host_trace(tracker,data,evidence_path=str(result)+'#sha256='+c.file_hash(result),host_mechanism=event['host_review']['host_mechanism'])
        out.update(status='completed',attempted=True,source=str(child),probe_sha256=c.file_hash(result),native_host_coverage=tracker.report() if tracker.states else None)
        try:out['coverage']=common_device(directory/'esp32_complete_lines.log',data['central_address_for_esp32_correlation'],'sc_passkey')
        except (ValueError,OSError) as exc:out['reason']='device application states unavailable: '+str(exc)
    except (ValueError,OSError,KeyError,TypeError,IndexError,StopIteration) as exc:out['reason']=str(exc)[:300]
    return out


def pk_environment(port):
    from srcs.Send_Packet.passkey_run_policy import provider_from_environment
    env=os.environ.copy()
    for key in ('OPENAI_API_KEY','GROK_API_KEY','XAI_API_KEY'):
        env.pop(key,None)
    e.require(provider_from_environment(env) is not None,'explicit owned fixed-passkey fixture required')
    required={'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6','BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY','BSFUZZ_PORT':port,'BSFUZZ_XML_PATH':str(gen.XML),'BSFUZZ_XML_SHA256':gen.XML_SHA}
    e.require(all(env.get(k)==v for k,v in required.items()),'Passkey environment differs from reviewed setup')
    env.update(BSFUZZ_TARGET_SERVICE_UUID16='0x180D',BSFUZZ_DISCOVERY_TIMEOUT='25',BSFUZZ_REFRESH_SECONDS='900',BSFUZZ_RAT='1',BSFUZZ_TARGET_ADDRESS='76:11:B6:3E:4F:DF',BSFUZZ_ORACLE_TIMELINE_CAPTURE='1')
    # Stage 5.6 supplementary design: fixed by code (fingerprinted in the design),
    # never taken from the operator's shell. See STATE_PROBE_POLICY in this file.
    e.require(env.get('BSFUZZ_STATE_PROBE_POLICY') in (None,STATE_PROBE_POLICY),'operator state-probe policy override refused')
    env['BSFUZZ_STATE_PROBE_POLICY']=STATE_PROBE_POLICY
    e.require(Path(port).is_absolute() and stat.S_ISCHR(Path(port).stat().st_mode),'dongle serial device missing')
    return env


def pk_command(manifest,original):
    return [sys.executable,str(ROOT/'srcs/ble_fuzzing.py'),'--passkey-integrated','--manifest',str(manifest),'--plan-dir',str(original),'--max-cases','1']


def run_pk(plan,out,serial_path,port):
    doc=verify_pk(plan);env=pk_environment(port);serial_path=p.external(serial_path);e.serial_start(serial_path)
    out=gen.create_output(p.external(out));shutil.copytree(plan,out/'plan')
    plan=out/'plan';e.require(verify_pk(plan)==doc,'plan snapshot differs')
    e.write_json(out/'run.json',{'format':'stage55-pk-run-1','run_id':'pk-'+uuid.uuid4().hex,'plan_sha256':c.file_hash(plan/'plan.json'),'started_utc':e.utc(),'runtime_budget_seconds':doc['configuration']['seconds'],'state_probe_policy':STATE_PROBE_POLICY,'device_identity_policy':'unverified_recorded_not_stopped'})
    for number in range(1,len(doc['selected'])+1):
        manifest=plan/f'case_{number:03d}.json';log=out/f'preflight_{number:03d}.log'
        proc=bounded(pk_command(manifest,doc['original_plan'])+['--plan'],log,time.monotonic()+240,env)
        e.require(proc['returncode']==0 and not proc['timed_out'] and 'GATE: READY OFFLINE' in log.read_text(),'Passkey preflight failed; no candidate dispatched')
    ref=out/'reference';ref.mkdir();before=e.serial_start(serial_path)
    e.write_json(ref/'started.json',{'serial_start':before,'started_utc':e.utc()})
    start=time.monotonic_ns();proc=bounded([sys.executable,'-m','scripts.stage55_platform','_reference'],ref/'host.log',time.monotonic()+jw.REFERENCE_TIMEOUT,env)
    try:
        time.sleep(jw.SERIAL_TAIL_SECONDS);sr=jw.device_slice(ref,serial_path,before)
        reviewed=reference_review(ref,proc);reason=None
    except (ValueError,OSError,KeyError,TypeError,KeyboardInterrupt) as exc:sr=None;reviewed=None;reason=str(exc) or type(exc).__name__
    e.write_json(ref/'receipt.json',{'process':proc,'serial_receipt':sr,'review':reviewed,'reason':reason,'elapsed_ns':time.monotonic_ns()-start,'files':jw.output_inventory(ref)})
    print('REFERENCE '+('PASSED' if reviewed else 'FAILED')+' (separate from candidates)',flush=True)
    (out/'cases').mkdir();origin=time.monotonic_ns();deadline=origin+doc['configuration']['seconds']*10**9
    stop=None if reviewed else 'reference_failed'
    for number,item in enumerate(doc['selected'],1):
        if stop:break
        if time.monotonic_ns()>=deadline:stop='campaign_time_budget_reached';break
        directory=out/'cases'/f'case_{number:03d}';directory.mkdir()
        try:before=e.serial_start(serial_path)
        except (OSError,ValueError,KeyboardInterrupt):stop='serial_start_failed';break
        start=time.monotonic_ns()
        if start>=deadline:stop='campaign_time_budget_reached';break
        e.write_json(directory/'started.json',{'start_offset_ns':start-origin,'serial_start':before,'started_utc':e.utc()})
        manifest=plan/f'case_{number:03d}.json'
        command=pk_command(manifest,doc['original_plan'])+['--live','--ack-live-campaign','--unattended','--evidence-mode','serial_file','--device-events-file',str(serial_path)]
        remaining=max(0,(deadline-time.monotonic_ns())/1e9)
        proc=bounded(command,directory/'host.log',time.monotonic()+min(120,remaining),env) if remaining else {'returncode':None,'timed_out':True,'started':False}
        try:time.sleep(jw.SERIAL_TAIL_SECONDS);sr=jw.device_slice(directory,serial_path,before);serial_error=None
        except (OSError,ValueError,KeyboardInterrupt) as exc:sr=None;serial_error=str(exc) or type(exc).__name__
        outcome=inspect_pk_case(directory,manifest,proc)
        end=time.monotonic_ns()
        e.write_json(directory/'receipt.json',{'process':proc,'serial_receipt':sr,'serial_error':serial_error,'outcome':outcome,'end_offset_ns':end-origin,'files':jw.output_inventory(directory)})
        print(f'CASE {number}/{len(doc["selected"])}: {outcome["status"]}; attempted={outcome["attempted"]}',flush=True)
        if outcome['status']!='completed' or serial_error:stop='prior_case_stopped'
    e.write_json(out/'finish.json',{'elapsed_ns':time.monotonic_ns()-origin,'reason':stop,'receipt_sha256':{str(x.relative_to(out)):c.file_hash(x) for x in out.glob('cases/*/receipt.json')},'reference_sha256':c.file_hash(ref/'receipt.json')})
    reviewed=review_pk(out)
    campaign,sources,mapping,rows=reviewed
    e.write_json(out/'summary.json',campaign);e.write_rows(out/'outcomes.jsonl',rows)
    e.write_json(out/'sources.json',{'format':'paired-sources-1','sources':sources});e.write_rows(out/'trace_mapping.jsonl',mapping)
    return reviewed


def review_pk(out):
    out=p.external(out);doc=verify_pk(out/'plan');run=e.read_json(out/'run.json')
    e.require(run['plan_sha256']==c.file_hash(out/'plan/plan.json') and run['runtime_budget_seconds']==doc['configuration']['seconds'],'run plan mismatch')
    finish=e.read_json(out/'finish.json') if (out/'finish.json').is_file() else None
    ref_path=out/'reference/receipt.json';ref=e.read_json(ref_path) if ref_path.is_file() else None
    if ref:
        e.require(ref['files']==jw.output_inventory(ref_path.parent),'reference artifact changed')
        if ref['review'] is not None:e.require(reference_review(ref_path.parent,ref['process'])==ref['review'],'reference review differs')
    if finish:e.require(ref and finish['reference_sha256']==c.file_hash(ref_path) and finish['receipt_sha256']=={str(x.relative_to(out)):c.file_hash(x) for x in out.glob('cases/*/receipt.json')},'run receipt inventory differs')
    rows=[];sources=[];mapping=[];previous=0;stopped=not(ref and ref['review']);seen=set()
    for number,item in enumerate(doc['selected'],1):
        directory=out/'cases'/f'case_{number:03d}';marker=directory/'started.json';receipt=directory/'receipt.json'
        branch='state' if item['kind']=='original_state_early' else 'field';identity=run['run_id']+':'+str(number)
        row={'execution_id':identity,'number':number,'branch':branch,'selected':item,'started':marker.is_file(),'attempted':False,'status':'not_started','reason':finish['reason'] if finish else 'parent_incomplete','start_offset_ns':None,'end_offset_ns':None,'coverage':None,'native_host_coverage':None}
        if marker.is_file():
            e.require(not stopped,'dispatch after stop/unstarted case');start=e.read_json(marker)['start_offset_ns']
            e.require(type(start) is int and previous<=start<doc['configuration']['seconds']*10**9,'invalid dispatch clock')
            row.update(attempted=None,status='interrupted',start_offset_ns=start)
            if receipt.is_file():
                r=e.read_json(receipt);e.require(r['files']==jw.output_inventory(directory),'case artifact changed')
                expected=inspect_pk_case(directory,out/'plan'/f'case_{number:03d}.json',r['process'])
                e.require(expected==r['outcome'],'case evidence differs')
                end=r['end_offset_ns'];e.require(type(end) is int and end>=start and (finish is None or end<=finish['elapsed_ns']),'invalid end clock');previous=end
                row.update(expected,end_offset_ns=end)
                if expected['source']:
                    source=expected['source'];e.require(source not in seen,'child source repeated');seen.add(source)
                    rid=run['run_id']+'-case'+str(number)
                    sources.append({'kind':'campaign','path':source,'pairing':'passkey_entry','configuration':'passkey_entry','seed':doc['seed'],'run_id':rid,'partition':'development'})
                    mapping.append({'case_id':rid+':1','execution_id':identity,'configuration':'bsfuzzer_passkey','campaign_id':run['run_id'],'seed':doc['seed'],'end_offset_ns':end,'branch':branch,'generator':'bsfuzzer','probe_sha256':expected['probe_sha256']})
                stopped=expected['status']!='completed' or bool(r['serial_error'])
            else:stopped=True
        else:
            e.require(not receipt.exists(),'receipt without dispatch marker');stopped=True
        rows.append(row)
    counts={'scheduled':len(rows),'started':sum(x['started'] for x in rows),'completed':sum(x['status']=='completed' for x in rows),'not_started':sum(not x['started'] for x in rows),'attempted':sum(x['attempted'] is True for x in rows),'not_attempted':sum(x['attempted'] is False for x in rows),'attempt_unknown':sum(x['attempted'] is None for x in rows),'status_counts':dict(Counter(x['status'] for x in rows))}
    elapsed=finish['elapsed_ns'] if finish else None
    campaign={'configuration':'bsfuzzer_passkey','seed':doc['seed'],'campaign_id':run['run_id'],'source_directory':str(out),'source_type':'stage55_single_case_passkey','run_status':'completed' if finish and counts['completed']==counts['scheduled'] and not finish['reason'] else 'stopped',
              'partition':'development','counts':counts,'requested_case_budget':doc['configuration']['fields']+doc['configuration']['states'],
              'rates':m.execution_rates(counts,elapsed_ns=elapsed,time_budget_seconds=doc['configuration']['seconds']),
              'coverage':m.coverage_curve(rows,'sc_passkey',elapsed_ns=elapsed),'native_host_coverage':m.coverage_curve([dict(x,coverage=x['native_host_coverage']) for x in rows],'sc_passkey',elapsed_ns=elapsed),
              'coverage_basis':'common_esp32_application_states_only_no_edges','coverage_clock_basis':'candidate_phase_start','configuration_sha256':c.digest(doc['configuration']),
              'reference_status':'passed' if ref and ref['review'] else 'failed_or_incomplete','reference_elapsed_seconds':ref['elapsed_ns']/1e9 if ref else None,
              'generation':{'historical_generation_api_requests':None,'generation_api_requests':None,'generation_elapsed_seconds':None,'branch_allocation':doc['allocation']},'final_comparison_authorized':False,
              'state_probe_policy':run.get('state_probe_policy','stop_on_inconclusive'),'device_identity_counts':dict(Counter(x.get('device_identity') or 'not_recorded' for x in rows if x['status']=='completed'))}
    if (out/'summary.json').exists():e.require(e.read_json(out/'summary.json')==campaign,'saved campaign summary differs')
    if (out/'outcomes.jsonl').exists():e.require(e.read_rows(out/'outcomes.jsonl')==rows,'saved outcome ledger differs')
    if (out/'sources.json').exists():e.require(e.read_json(out/'sources.json')=={'format':'paired-sources-1','sources':sources},'saved sources differ')
    if (out/'trace_mapping.jsonl').exists():e.require(e.read_rows(out/'trace_mapping.jsonl')==mapping,'saved mapping differs')
    return campaign,sources,mapping,rows


def reference_worker():
    """Reuse the existing reference; supply its existing optional SUL provider.

    Instance constructor wrapper confined to this fresh child. No change to
    packet generation or authentication. Never place the fixture in argv.
    """
    from unittest.mock import patch
    from BSFuzz.srcs.Send_Packet import Bluetooth_SUL as module
    from srcs.Send_Packet.passkey_run_policy import provider_from_environment
    from scripts import run_stage32_full_pairing as reference
    provider=provider_from_environment();e.require(provider is not None,'fixed lab fixture required')
    original=module.Bluetooth_SUL
    def constructor(*args,**kwargs):
        e.require(kwargs.get('passkey_entry') is True and 'passkey_provider' not in kwargs,'unexpected reference constructor')
        return original(*args,**kwargs,passkey_provider=provider)
    with patch.object(module,'Bluetooth_SUL',constructor),patch.object(sys,'argv',[str(ROOT/'scripts/run_stage32_full_pairing.py'),'--live']):
        return reference.main()


def generation_receipt(root,d,generator,seed):
    folder=root/'generation'/str(seed);source=folder/jw.SOURCE_DIRS[generator]
    receipt=e.read_json(folder/(jw.SOURCE_DIRS[generator]+'.receipt.json'))
    e.require(receipt['design_sha256']==c.file_hash(root/'design.json') and receipt['partition']==d['partition'] and receipt['generator']==generator and receipt['seed']==seed and receipt['summary_sha256']==c.file_hash(source/'summary.json') and (d['partition']!='heldout' or receipt['reused'] is False),'generation receipt differs from design')
    _,verified=jw.load_generation(source,generator)
    return verified


def check_plan_origin(root,d,name,seed,doc):
    e.require(doc['configuration']==d['configuration'] and doc['seed']==seed,'plan outside frozen design')
    if name!='bsfuzzer_passkey':
        generator=name.removesuffix('_justworks')
        e.require(doc['generators']==[generator] and doc['generation_runs'][generator]==generation_receipt(root,d,generator,seed),'plan generation snapshot not from this design')


def plan_slot(root,d,name,seed,original=None):
    e.require(not (root/'frozen_plans.json').exists(),'plans frozen')
    key=slot(d,name,seed);dest=root/'plans'/key
    if name=='bsfuzzer_passkey':
        e.require(original is not None,'original inventory plan required')
        return plan_pk(d['configuration'],seed,original,dest)
    e.require(original is None,'original plan option applies only to Passkey')
    generator=name.removesuffix('_justworks')
    generation_receipt(root,d,generator,seed)
    doc=p.make_jw_plan(d['configuration'],generator,seed,root/'generation'/str(seed),dest)
    check_plan_origin(root,d,name,seed,doc)
    return doc


def freeze_plans(root,d):
    plans={}
    for seed in d['configuration']['seeds']:
        for name in p.CONFIGS:
            key=slot(d,name,seed);directory=root/'plans'/key
            doc=verify_pk(directory) if name=='bsfuzzer_passkey' else p.verify_jw_plan(directory)
            check_plan_origin(root,d,name,seed,doc)
            plans[key]=c.file_hash(directory/'plan.json')
    e.require(not list((root/'runs').iterdir()),'freeze plans before any campaign launch')
    e.write_json(root/'frozen_plans.json',{'design_sha256':c.file_hash(root/'design.json'),'plans':plans,'created_utc':e.utc()})
    return plans


def verify_frozen_slot(root,d,key,plan):
    path=root/'frozen_plans.json'
    if not path.exists():
        e.require(d['partition']!='heldout','freeze every heldout plan before the first run')
        return
    frozen=e.read_json(path)
    e.require(frozen['design_sha256']==c.file_hash(root/'design.json') and frozen['plans'].get(key)==c.file_hash(plan/'plan.json'),'frozen plan mismatch')
    e.require(set(frozen['plans'])=={slot(d,name,seed) for seed in d['configuration']['seeds'] for name in p.CONFIGS},'incomplete frozen slot inventory')


def run_slot(root,d,name,seed,serial_path,port,owned,firmware_hash):
    key=slot(d,name,seed);plan=root/'plans'/key;out=root/'runs'/key
    e.require(owned,'owned laboratory ESP32 acknowledgement required')
    expected=d['setup']['passkey_firmware' if name=='bsfuzzer_passkey' else 'jw_firmware']
    e.require(firmware_hash==expected,'active firmware attestation differs from frozen setup')
    e.require(not out.exists(),'run slot already exists; preserve it, no automatic retry')
    verify_frozen_slot(root,d,key,plan)
    if name=='bsfuzzer_passkey':doc=verify_pk(plan)
    else:doc=p.verify_jw_plan(plan)
    check_plan_origin(root,d,name,seed,doc)
    # Bind the fresh launch to the design before either executor starts. A
    # copied historical run cannot acquire this receipt via a collect command.
    receipt=root/'runs'/f'{key}.launch.json'
    e.write_json(receipt,{'format':'stage55-launch-1','design_sha256':c.file_hash(root/'design.json'),'slot':key,
               'plan_sha256':c.file_hash(plan/'plan.json'),'partition':d['partition'],'firmware_attestation':firmware_hash,
               'port':port,'started_utc':e.utc()})
    if name=='bsfuzzer_passkey':return run_pk(plan,out,serial_path,port)[0]
    return p.run_jw(plan,out,serial_path,port,True,True)


def jw_common(directory):
    """Reproject actual JW device slices using exactly the new common parser."""
    rows,sources,mapping=p.collect_jw(directory)
    e.require(len(rows)==1 and rows[0]['source_type']=='stage54_jw','mixed/historical smoke cannot enter new experiment')
    row=rows[0];outcomes=e.read_rows(directory/'outcomes.jsonl');observed=[]
    for o in outcomes:
        report=None
        if o['started'] and o.get('evidence') and o['evidence'].get('central'):
            path=directory/'cases'/f"case_{o['number']:03d}"/'esp32_complete_lines.log'
            try:report=common_device(path,o['evidence']['central'],'sc')
            except (OSError,ValueError):pass
        observed.append({'execution_id':o.get('execution_id',row['campaign_id']+':'+str(o['number'])),'started':o['started'],
                         'end_offset_ns':o.get('campaign_end_offset_ns'),'coverage':report})
    row['native_host_coverage']=None
    row['coverage']=m.coverage_curve(observed,'sc',elapsed_ns=e.read_json(directory/'summary.json')['campaign_wall_elapsed_ns'])
    row['coverage_basis']='common_esp32_application_states_only_no_edges'
    return row,sources,mapping


def check_launch_receipt(root,d,key,name,plan,receipt):
    """Bind both pairing modes to their actual prospective launch metadata."""
    firmware_key='passkey_firmware' if name=='bsfuzzer_passkey' else 'jw_firmware'
    e.require(receipt.get('format')=='stage55-launch-1' and
              receipt.get('design_sha256')==c.file_hash(root/'design.json') and
              receipt.get('slot')==key and receipt.get('partition')==d['partition'] and
              receipt.get('plan_sha256')==c.file_hash(plan/'plan.json') and
              receipt.get('firmware_attestation')==d['setup'][firmware_key] and
              isinstance(receipt.get('port'),str) and bool(receipt['port']) and
              isinstance(receipt.get('started_utc'),str) and receipt['started_utc']>=d['created_utc'],
              'launch/design mismatch')


def collection_document(root,d):
    runs=[];sources=[];mapping=[];missing=[];incomplete=[]
    for seed in d['configuration']['seeds']:
        for name in p.CONFIGS:
            key=slot(d,name,seed);directory=root/'runs'/key;plan=root/'plans'/key;launch=root/'runs'/f'{key}.launch.json'
            if not directory.is_dir():
                missing.append(key);continue
            receipt=e.read_json(launch)
            verify_frozen_slot(root,d,key,plan)
            check_launch_receipt(root,d,key,name,plan,receipt)
            if name=='bsfuzzer_passkey':
                if not (directory/'run.json').is_file():incomplete.append(key);continue
                row,ss,mm,_=review_pk(directory);inner=e.read_json(directory/'run.json');snapshot=directory/'plan/plan.json'
            else:
                if not (directory/'summary.json').is_file():incomplete.append(key);continue
                row,ss,mm=jw_common(directory);inner=e.read_json(directory/'run_manifest.json');snapshot=directory/'plan.json'
            e.require(c.file_hash(snapshot)==receipt['plan_sha256'] and row['configuration']==name and row['seed']==seed and row['configuration_sha256']==c.digest(d['configuration']),'run/design snapshot mismatch')
            e.require(inner['started_utc']>=receipt['started_utc']>=d['created_utc'],'run predates prospective launch/design')
            row['partition']=d['partition'];runs.append(row)
            sources.extend(dict(x,partition=d['partition']) for x in ss);mapping.extend(mm)
    e.require(len({x['run_id'] for x in sources})==len(sources) and len({x['path'] for x in sources})==len(sources),'repeated source')
    e.require(len({x['case_id'] for x in mapping})==len(mapping) and len({x['execution_id'] for x in mapping})==len(mapping),'repeated mapped execution')
    report={'format':'stage55-collection-1','design_sha256':c.file_hash(root/'design.json'),'partition':d['partition'],
            'configuration':d['configuration'],'runs':runs,'missing_slots':missing,'incomplete_slots':incomplete,
            'aggregates':p.aggregates(runs,d['configuration']),'mapped_case_count':len(mapping),'api_budget':budget_status(root,d),
            'rq2_comparability_authorized':False,'common_coverage_scope':'observed ESP32 application states only; no comparative transition inference',
            'limitations':['Native Passkey strict host coverage kept separate; native JW depth differs.','Common application state lower bounds do not establish full protocol-state or transition coverage.','Case budgets match requested field/state counts, not historical generator compute.','Historical BSFuzzer generation latency/cost unknown.','No RF delivery proof; worker and reference overhead are recorded separately.']}
    # Transition coverage is unobservable from the shared application evidence.
    # Keep raw zero credited edges in per-case reports; aggregate comparison is
    # explicitly unavailable rather than a misleading zero-performance claim.
    for row in report['runs']:
        row['unfilled_requested_slots']=row['requested_case_budget']-row['counts']['scheduled']
        e.require(row['unfilled_requested_slots']>=0,'scheduled exceeds requested budget')
        row['requested_case_utilization']=m.ratio(row['counts']['started'],row['requested_case_budget'])
        row['comparable_transition_fraction']=None
        row['common_state_lower_bound']=row['coverage']['state_fraction'] if row['coverage']['evidence_available'] else None
    for entry in report['aggregates'].values():
        for k in ('transition_fraction','mode_transition_fraction','shared_transition_fraction'):
            entry['statistics'][k]=m.seed_stats({s:None for s in d['configuration']['seeds']})
    return report,{'format':'paired-sources-1','sources':sources},mapping


def collect(root,d,out):
    report,sources,mapping=collection_document(root,d);out=gen.create_output(p.external(out))
    e.write_json(out/'report.json',report);e.write_json(out/'sources.json',sources);e.write_rows(out/'trace_mapping.jsonl',mapping)
    if sources['sources']:
        from Comparison.inputs import load_cases
        from Comparison.runner import development_gate
        cases=load_cases(out/'sources.json')
        e.require(len(cases)==len(mapping) and {x['info']['case_id'] for x in cases}=={x['case_id'] for x in mapping},'trace source and mapping differ')
        if d['partition']=='heldout':development_gate(cases,list(d['development_inventories']))
    flat=[];curves=[]
    for r in report['runs']:
        base={k:r[k] for k in ('configuration','seed','campaign_id','run_status','requested_case_budget','coverage_basis')}
        coverage=r['coverage'];observed=bool(coverage['evidence_available'])
        flat.append(dict(base,**r['counts'],**r['rates'],unfilled_requested_slots=r['unfilled_requested_slots'],
                         requested_case_utilization=r['requested_case_utilization'],
                         common_state_lower_bound=r['common_state_lower_bound'],comparable_transition_fraction=None,
                         observed_state_count=coverage['covered_states'] if observed else None,
                         union_state_denominator=coverage['denominator_states'],
                         union_transition_denominator=coverage['denominator_transitions'],
                         mode_state_lower_bound=coverage['mode_state_fraction'] if observed else None,
                         mode_state_denominator=coverage['mode_denominator_states'],
                         shared_state_lower_bound=coverage['shared_state_fraction'] if observed else None,
                         shared_state_denominator=coverage['shared_denominator_states'],
                         evidence_available=coverage['evidence_available'],
                         evidence_missing_started=coverage['evidence_missing_started'],
                         evidence_rate_started=coverage['evidence_rate_started']))
        curves.extend(dict(base,**x) for x in r['coverage']['points'])
    p.write_csv(out/'campaigns.csv',flat,['configuration','seed','campaign_id','run_status','requested_case_budget','unfilled_requested_slots','requested_case_utilization','scheduled','started','attempted','attempt_unknown','completed','not_started','elapsed_seconds','completed_per_second','time_budget_utilization','common_state_lower_bound','comparable_transition_fraction','observed_state_count',
        'union_state_denominator','union_transition_denominator','mode_state_lower_bound','mode_state_denominator',
        'shared_state_lower_bound','shared_state_denominator','evidence_available','evidence_missing_started',
        'evidence_rate_started','coverage_basis'])
    p.write_csv(out/'coverage_growth.csv',curves,['configuration','seed','campaign_id','scheduled_index','elapsed_seconds','evidence_available','covered_states','state_fraction','coverage_basis'])
    statistics=[]
    for name,entry in report['aggregates'].items():
        for metric,stats in entry['statistics'].items():
            statistics.append(dict(configuration=name,metric=metric,n_seeds=stats['n_seeds'],mean=stats['mean'],sample_sd=stats['sample_sd'],ci95_low=stats['ci95'][0] if stats['ci95'] else None,ci95_high=stats['ci95'][1] if stats['ci95'] else None,missing_seeds=';'.join(map(str,stats['missing_seeds']))))
    p.write_csv(out/'seed_statistics.csv',statistics,['configuration','metric','n_seeds','mean','sample_sd','ci95_low','ci95_high','missing_seeds'])
    p.write_csv(out/'generation_metrics.csv',[dict(configuration=r['configuration'],seed=r['seed'],**r['generation']) for r in report['runs']],['configuration','seed','proposed','eligible','eligibility_rate','unique_exact_eligible','unique_normalized_eligible','unique_action_eligible','generation_elapsed_seconds','import_elapsed_seconds','proposed_per_generation_second','generation_api_requests','generation_input_tokens','generation_output_tokens','generation_cost_usd_estimate'])
    p.write_csv(out/'native_passkey_diagnostic.csv',[dict(configuration=r['configuration'],seed=r['seed'],**x) for r in report['runs'] if r.get('native_host_coverage') for x in r['native_host_coverage']['points']],['configuration','seed','scheduled_index','elapsed_seconds','evidence_available','covered_states','covered_transitions','state_fraction','transition_fraction'])
    e.write_json(out/'collection_manifest.json',{'format':'stage55-collection-manifest-1','design':str(root),'design_sha256':c.file_hash(root/'design.json'),'files':{f.name:c.file_hash(f) for f in out.iterdir() if f.is_file()}})
    return report


def verify_collection(directory):
    directory=p.external(directory);manifest=e.read_json(directory/'collection_manifest.json');root,d=design(manifest['design'])
    e.require(manifest['design_sha256']==c.file_hash(root/'design.json') and set(manifest['files'])=={'report.json','sources.json','trace_mapping.jsonl','campaigns.csv','coverage_growth.csv','seed_statistics.csv','generation_metrics.csv','native_passkey_diagnostic.csv'},'collection design or file set differs')
    for name,sha in manifest['files'].items():e.require(c.file_hash(jw.source_file(directory,name))==sha,'collection file changed: '+name)
    report,sources,mapping=collection_document(root,d)
    # Reservation totals can legitimately increase after collection. Verify all
    # other reconstructed data, retain historical budget snapshot as such.
    old=e.read_json(directory/'report.json');report['api_budget']=old['api_budget']
    e.require(old==report and sources==e.read_json(directory/'sources.json') and mapping==e.read_rows(directory/'trace_mapping.jsonl'),'collection differs from reviewed runs')
    if sources['sources']:
        from Comparison.inputs import load_cases
        from Comparison.runner import development_gate
        cases=load_cases(directory/'sources.json')
        e.require(len(cases)==len(mapping) and {x['info']['case_id'] for x in cases}=={x['case_id'] for x in mapping},'trace mapping differs')
        if d['partition']=='heldout':development_gate(cases,list(d['development_inventories']))
    return root,d,report,mapping


def evaluate(collection,action,out,scopes=None,limit=None,labels=None):
    from scripts.paired_validation import main as paired
    from Comparison.inputs import load_cases
    root,d,report,_=verify_collection(collection);collection=p.external(collection);out=p.external(out)
    e.require(not out.exists(),'evaluation output already exists')
    cmd=[{'prepare':'prepare','labels':'labels','oracle':'run','validate':'run'}[action],'--sources',str(collection/'sources.json'),'--out',str(out)]
    if action!='prepare':cmd+=['--scopes',str(p.external(scopes))]
    if action=='oracle':
        e.require(d['partition']=='development','heldout runs require paired live evaluation');cmd+=['--oracle-only']
    if action=='validate':
        n=len(load_cases(collection/'sources.json'))
        e.require(root/'validation' in out.parents,'paid validation output must be inside frozen design validation directory')
        e.require(type(limit) is int and limit>0,'explicit request allowance required')
        cmd+=['--live','--max-cases',str(n),'--max-api-requests',str(limit)]
        for path in d['development_inventories']:cmd+=['--development-inventory',path]
        with exclusive(root):
            # Freeze the reviewed scope and independent labels for every paid
            # evaluation, including the pilot. UNRESOLVED remains legal.
            e.require(limit<=budget_status(root,d)['validation']['remaining'],
                      'experiment-wide API allowance exhausted')
            from Comparison.metrics import load_labels
            from Comparison.runner import load_scopes, reference
            from Comparison.inputs import frozen_rules, digest as scope_digest
            e.require(labels is not None,'live labels must be independently reviewed and frozen before predictions')
            cases=load_cases(collection/'sources.json');rules,_,_=frozen_rules()
            refs=[reference(x,ROOT/'result/log_file/Esp32/answer_result1_converted.json',ROOT/'result/log_file/Esp32/answer_result2.json') for x in cases]
            reviewed=load_scopes(scopes,cases,refs,rules,True)
            load_labels(p.external(labels),{x['info']['case_id']:{'case':x['info'],'scope_sha256':scope_digest(reviewed[x['info']['case_id']])} for x in cases},d['partition']=='heldout')
            e.write_json(root/'reservations'/(c.digest(['labels',str(out)])+'.labels'),{'labels_sha256':c.file_hash(labels),'scopes_sha256':c.file_hash(scopes),'scope_content_sha256':scope_digest(reviewed),'collection_sha256':c.file_hash(collection/'collection_manifest.json')})
            reserve(root,d,'validation',str(out),limit)
            rc=paired(cmd)
            e.require(rc!=0 or (out/'transport_summary.json').is_file(),
                      'completed live validation lacks audited transport receipt')
            if (out/'transport_summary.json').is_file():
                audit=e.read_json(out/'transport_summary.json');e.require(audit['observed_requests']<=limit and audit['request_budget']==limit,'transport budget receipt differs')
            return rc
    return paired(cmd)


def primary_seed_metrics(joined,mapping,seeds):
    """Common-evidence binary labels; missing seeds are not zero accuracy."""
    from Comparison.metrics import measure, prediction, VIEWS
    by_case={x['case_id']:x for x in mapping}
    e.require(len(by_case)==len(mapping) and len(joined)==len(mapping) and
              {x['case_id'] for x in joined}==set(by_case),'scored population differs')
    e.require(all(x['configuration'] in p.CONFIGS and x['seed'] in seeds for x in mapping),
              'mapped case outside configured matrix')
    rows=[];summary={}
    for name in p.CONFIGS:
        values={view:{seed:None for seed in seeds} for view in VIEWS}
        for seed in seeds:
            group=[x for x in joined if by_case[x['case_id']]['configuration']==name and
                   by_case[x['case_id']]['seed']==seed]
            eligible=[x for x in group if x['eligible'] and x['label'] in ('PASS','FAIL') and
                      x['evidence_class']=='common_reviewed']
            for view in VIEWS:
                result=measure([(x['label'],prediction(x,view)) for x in eligible])
                values[view][seed]=result['accuracy']
                rows.append(dict(configuration=name,seed=seed,validator=view,
                                 source_cases=len(group),**result))
        summary[name]={view:m.seed_stats(values[view]) for view in VIEWS}
        summary[name]['oracle_minus_llm_accuracy']=m.seed_stats({
            seed:values['oracle'][seed]-values['llm'][seed]
            if values['oracle'][seed] is not None and values['llm'][seed] is not None else None
            for seed in seeds})
    return rows,summary


def check_live_score_receipt(root,collection,run,labels,manifest):
    reservation=root/'reservations'/(c.digest(['validation',str(run)])+'.json')
    e.require(root/'validation' in run.parents and reservation.is_file(),
              'live evaluation lacks design reservation')
    reserved=e.read_json(reservation)
    e.require(reserved['kind']=='validation' and reserved['operation']==str(run) and
              reserved['design_sha256']==c.file_hash(root/'design.json'),'live reservation differs')
    frozen=e.read_json(root/'reservations'/(c.digest(['labels',str(run)])+'.labels'))
    e.require(frozen['labels_sha256']==c.file_hash(labels) and
              frozen['scope_content_sha256']==manifest['scopes_sha256'] and
              frozen['collection_sha256']==c.file_hash(Path(collection)/'collection_manifest.json'),
              'live labels, scopes or collection changed after freeze')
    audit=e.read_json(run/'transport_summary.json')
    e.require(type(audit['observed_requests']) is int and
              0<=audit['observed_requests']<=reserved['reserved_requests'] and
              audit['request_budget']==reserved['reserved_requests'],'transport budget receipt differs')


def score(collection,run,labels,out,price=None,mappings=None):
    from Comparison.inputs import load_cases
    from Comparison.metrics import score as paired_score, group_metrics, efficiency, rates, VIEWS
    root,d,report,mapping=verify_collection(collection);run=p.external(run);out=p.external(out)
    manifest=e.read_json(run/'run_manifest.json')
    e.require(manifest['source_config_sha256']==c.file_hash(Path(collection)/'sources.json') and manifest['partition']==d['partition'],'predictions not from this collection/partition')
    raw=e.read_rows(run/'predictions.jsonl');cases=load_cases(Path(collection)/'sources.json')
    e.require([x['case'] for x in raw]==[x['info'] for x in cases],'prediction inventory differs')
    if manifest['mode']=='live' or d['partition']=='heldout':
        check_live_score_receipt(root,collection,run,labels,manifest)
    metrics=paired_score(run,p.external(labels),out,mappings_path=p.external(mappings) if mappings else None,price_path=p.external(price) if price else None)
    joined=e.read_rows(out/'joined.jsonl');by_case={x['case_id']:x for x in mapping}
    e.require(len(joined)==len(mapping) and {x['case_id'] for x in joined}==set(by_case),'scored population differs')
    extra={'format':'stage55-analysis-1','partition':d['partition'],'collection_sha256':c.file_hash(Path(collection)/'collection_manifest.json'),'groups':{},'fault_curves':[]}
    for name in p.CONFIGS:
        subset=[x for x in joined if by_case[x['case_id']]['configuration']==name]
        if subset:
            ids={x['case_id'] for x in subset};extra['groups'][name]=dict(group_metrics(subset),efficiency=efficiency([x for x in raw if x['case']['case_id'] in ids],rates(price)))
    for campaign in report['runs']:
        subset=[x for x in joined if by_case[x['case_id']]['campaign_id']==campaign['campaign_id']]
        clocks={x['case_id']:by_case[x['case_id']]['end_offset_ns'] for x in subset};elapsed=campaign['rates']['elapsed_seconds'];ns=None if elapsed is None else round(elapsed*1e9)
        extra['fault_curves'].append({'configuration':campaign['configuration'],'seed':campaign['seed'],'campaign_id':campaign['campaign_id'],'unexported_scheduled_cases':campaign['counts']['scheduled']-len(subset),'unresolved_or_excluded':sum(not x['eligible'] or x['label'] not in ('PASS','FAIL') for x in subset),'reviewed_binary_cases':sum(x['eligible'] and x['label'] in ('PASS','FAIL') for x in subset),'confirmed_observed':m.fault_curve(subset,clocks,elapsed_ns=ns),'by_validator':{v:m.fault_curve(subset,clocks,validator=v,elapsed_ns=ns) for v in VIEWS}})
    seed_rows,seed_summary=primary_seed_metrics(joined,mapping,d['configuration']['seeds'])
    extra['primary_accuracy_seed_statistics']=seed_summary
    e.write_json(out/'campaign_analysis.json',extra)
    p.write_csv(out/'primary_metrics_by_configuration_seed.csv',seed_rows,
                ['configuration','seed','validator','source_cases','n','accuracy','conditional_accuracy',
                 'precision','recall','f1','false_positive','false_positive_rate','missed_violations',
                 'coverage','abstention_rate','error_rate'])
    records=[]
    for row in extra['fault_curves']:
        for view,curve in [('confirmed_observed',row['confirmed_observed'])]+list(row['by_validator'].items()):
            records.extend(dict(configuration=row['configuration'],seed=row['seed'],view=view,**x) for x in curve['points'])
    p.write_csv(out/'fault_growth.csv',records,['configuration','seed','view','elapsed_seconds','fault_id','cumulative_timed_faults'])
    return metrics


def figures(collection,out,score_dir=None):
    _,d,report,_=verify_collection(collection);out=gen.create_output(p.external(out))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    created=[]
    def bars(name,labels,values,ylabel):
        good=[(label,value) for label,value in zip(labels,values) if value is not None]
        if not good:return
        fig,ax=plt.subplots(figsize=(8,4));ax.bar([x[0] for x in good],[x[1] for x in good]);ax.set_ylabel(ylabel);ax.tick_params(axis='x',rotation=20);fig.tight_layout();fig.savefig(out/(name+'.png'),dpi=150);plt.close(fig);created.append(name)
    labels=[f"{r['configuration']}\n{r['seed']}" for r in report['runs']]
    bars('common_state_lower_bounds',labels,[r['common_state_lower_bound'] for r in report['runs']],'Observed application-state fraction (union denominator)')
    bars('execution_completion',labels,[r['rates']['completion_rate_scheduled'] for r in report['runs']],'Completed / scheduled')
    bars('execution_throughput',labels,[r['rates']['completed_per_second'] for r in report['runs']],'Completed cases / candidate-phase second')
    bars('generation_eligibility',labels,[r['generation'].get('eligibility_rate') for r in report['runs']],'Eligible / proposed (JW only)')
    bars('generation_latency',labels,[r['generation'].get('generation_elapsed_seconds') for r in report['runs']],'Generation seconds (cached original unavailable)')
    bars('generation_cost',labels,[r['generation'].get('generation_cost_usd_estimate') for r in report['runs']],'Estimated generation cost (USD)')
    bars('native_passkey_transition_diagnostic',labels,[r['native_host_coverage']['transition_fraction'] if r.get('native_host_coverage') and r['native_host_coverage']['evidence_available'] else None for r in report['runs']],'Strict native Passkey observed transition fraction (not comparable to JW)')
    for axis in ('scheduled_index','elapsed_seconds'):
        fig,ax=plt.subplots();plotted=False
        for r in report['runs']:
            if not r['coverage']['evidence_available'] or (axis=='elapsed_seconds' and not r['coverage']['time_curve_complete']):continue
            pts=[x for x in r['coverage']['points'] if x[axis] is not None]
            if not pts:continue
            ax.step([0]+[x[axis] for x in pts],[0]+[x['state_fraction'] for x in pts],where='post',label=f"{r['configuration']} / {r['seed']}");plotted=True
        if plotted:
            ax.set_xlabel('Seconds from candidate-phase start' if axis=='elapsed_seconds' else 'Scheduled index');ax.set_ylabel('Observed application-state lower bound');ax.legend(fontsize=7);fig.tight_layout();name='state_growth_'+axis;fig.savefig(out/(name+'.png'),dpi=150);created.append(name)
        plt.close(fig)
    if score_dir:
        score_dir=p.external(score_dir);analysis=e.read_json(score_dir/'campaign_analysis.json');metrics=e.read_json(score_dir/'metrics.json')
        e.require(analysis['collection_sha256']==c.file_hash(Path(collection)/'collection_manifest.json') and metrics['partition']==d['partition'],'score/collection mismatch')
        group=metrics['groups']['pooled_all'];views=['oracle','llm'];common=group['common_evidence_labeled']['metrics']
        for metric in ('accuracy','precision','recall','f1','false_positive','missed_violations','coverage','abstention_rate','error_rate'):
            bars('validator_'+metric,views,[common[v][metric] for v in views],metric.replace('_',' ')+' (common evidence)')
        eff=group['efficiency_common_evidence']
        bars('validator_mean_latency',views,[eff[v+'_latency']['mean_ms'] for v in views],'Mean validation latency (ms; invoked LLM only)')
        bars('validator_median_latency',views,[eff[v+'_latency']['median_ms'] for v in views],'Median validation latency (ms; invoked LLM only)')
        bars('validator_api_requests',views,[0,eff['transport_accounting']['observed_requests']],'Observed audited API requests')
        bars('validator_api_cost',views,[0,eff['audited_token_cost_estimate_usd']],'Estimated audited token cost (USD)')
        for view in views:
            matrix=common[view]['confusion_matrix'];columns=list(matrix['PASS']);data=[[matrix[t][v] for v in columns] for t in ('PASS','FAIL')]
            fig,ax=plt.subplots();ax.imshow(data);ax.set_xticks(range(len(columns)),columns,rotation=25);ax.set_yticks([0,1],['PASS','FAIL']);ax.set_xlabel('Predicted');ax.set_ylabel('Ground truth')
            for i,row in enumerate(data):
                for j,value in enumerate(row):ax.text(j,i,str(value),ha='center',va='center')
            fig.tight_layout();name='confusion_'+view;fig.savefig(out/(name+'.png'),dpi=150);plt.close(fig);created.append(name)
        for row in analysis['fault_curves']:
            if not row['reviewed_binary_cases']:continue
            fig,ax=plt.subplots();plotted=False
            for view,curve in row['by_validator'].items():
                if not curve['time_curve_complete']:continue
                pts=curve['points'];ax.step([0]+[x['elapsed_seconds'] for x in pts],[0]+[x['cumulative_timed_faults'] for x in pts],where='post',label=view);plotted=True
            if plotted:
                ax.set_xlabel('Seconds from candidate-phase start');ax.set_ylabel('Distinct confirmed faults flagged among reviewed cases');ax.legend();fig.tight_layout();name=f"faults_{row['configuration']}_{row['seed']}";fig.savefig(out/(name+'.png'),dpi=150);created.append(name)
            plt.close(fig)
    e.write_json(out/'figure_manifest.json',{'created':created,'partition':d['partition'],'transition_comparison_unavailable':True,'collection_sha256':c.file_hash(Path(collection)/'collection_manifest.json')})
    return created


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    def path(a,name,**kwargs):a.add_argument(name,type=Path,required=True,**kwargs)
    a=sub.add_parser('init');path(a,'--root');path(a,'--config');path(a,'--setup');a.add_argument('--partition',choices=['development','heldout'],default='development');a.add_argument('--generation-api-requests',type=int,default=0);a.add_argument('--development-inventory',type=Path,action='append',default=[])
    a=sub.add_parser('generate');path(a,'--root');a.add_argument('--seed',type=int,required=True);a.add_argument('--generator',choices=c.GENERATORS,required=True);a.add_argument('--reuse',type=Path);a.add_argument('--live',action='store_true')
    for command in ('plan','run'):
        a=sub.add_parser(command);path(a,'--root');a.add_argument('--configuration',choices=p.CONFIGS,required=True);a.add_argument('--seed',type=int,required=True)
        if command=='plan':a.add_argument('--original-plan',type=Path)
        else:path(a,'--serial-log');a.add_argument('--port',default='/dev/ttyACM0');a.add_argument('--ack-owned-esp32',action='store_true');a.add_argument('--firmware-attestation',required=True)
    a=sub.add_parser('budget');path(a,'--root')
    a=sub.add_parser('freeze');path(a,'--root')
    a=sub.add_parser('review-passkey');path(a,'--run-dir')
    a=sub.add_parser('collect');path(a,'--root');path(a,'--out')
    a=sub.add_parser('review');path(a,'--collection')
    for command in ('prepare','labels','oracle','validate','score','figures'):
        a=sub.add_parser(command);path(a,'--collection');path(a,'--out')
        if command in ('labels','oracle','validate'):path(a,'--scopes')
        if command=='validate':a.add_argument('--max-api-requests',type=int,required=True);a.add_argument('--live',action='store_true',required=True);a.add_argument('--labels',type=Path)
        if command=='score':path(a,'--run-dir');path(a,'--labels');a.add_argument('--price-table',type=Path);a.add_argument('--llm-mappings',type=Path)
        if command=='figures':a.add_argument('--score-dir',type=Path)
    sub.add_parser('_reference',help=argparse.SUPPRESS)
    args=parser.parse_args(argv)
    try:
        action=args.command
        if action=='_reference':return reference_worker()
        if action=='init':print('DESIGN:',init(args.root,e.read_json(args.config),args.partition,args.generation_api_requests,args.development_inventory,e.read_json(args.setup)));return 0
        if action in ('generate','plan','run','budget','collect','freeze'):
            root,d=design(args.root)
            with exclusive(root):
                if action=='generate':print('GENERATION:',generation(root,d,args.generator,args.seed,reuse=args.reuse,live=args.live));return 0
                if action=='plan':doc=plan_slot(root,d,args.configuration,args.seed,args.original_plan);print('PLAN PASS:',doc['allocation']);return 0
                if action=='run':
                    result=run_slot(root,d,args.configuration,args.seed,args.serial_log,args.port,args.ack_owned_esp32,args.firmware_attestation)
                    print(json.dumps(result,indent=2));return 0 if result.get('campaign_status',result.get('run_status'))=='completed' else 2
                if action=='budget':print(json.dumps(budget_status(root,d),indent=2));return 0
                if action=='freeze':print('FROZEN:',len(freeze_plans(root,d)),'slots');return 0
                report=collect(root,d,args.out);print('COLLECTION:',len(report['runs']),'run slots;',report['mapped_case_count'],'mapped cases');return 0
        if action=='review-passkey':print(json.dumps(review_pk(args.run_dir)[0],indent=2));return 0
        if action=='review':_,_,report,_=verify_collection(args.collection);print('REVIEW PASS:',len(report['runs']),'run slots;',report['mapped_case_count'],'mapped cases');return 0
        if action in ('prepare','labels','oracle','validate'):return evaluate(args.collection,action,args.out,getattr(args,'scopes',None),getattr(args,'max_api_requests',None),getattr(args,'labels',None))
        if action=='score':score(args.collection,args.run_dir,args.labels,args.out,args.price_table,args.llm_mappings);print('SCORE PASS');return 0
        if action=='figures':print('FIGURES:',figures(args.collection,args.out,args.score_dir));return 0
    except (ValueError,OSError,KeyError,TypeError,IndexError,RuntimeError,subprocess.SubprocessError,ImportError) as exc:
        print('STOP:',exc,file=sys.stderr);return 2
    except KeyboardInterrupt:
        print('STOP: interrupted; preserve artifacts and reservations; no automatic replay',file=sys.stderr);return 130


if __name__=='__main__':sys.exit(main())
