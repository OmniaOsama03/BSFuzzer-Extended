#!/usr/bin/env python3
"""Stage 3.3.12: complete, resumable, OFFLINE executor preflight.

Runs the *actual* existing Passkey --plan route for every frozen manifest.
No BLE, LLM, packet mutation, automatic retries, or synthetic verdicts.
Successful receipts bind the whole schedule, source/metadata files and each
manifest to inspected per-case output, and can be reused only while identical.

A 607-candidate receipt verifies the offline executors, NOT on-air delivery,
authenticated-state coverage, successful pairing, or final evaluation parity.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from scripts.run_stage339_batches import inspect_schedule, Stage339BatchError
from scripts.stage339_experiment_planner import make_schedule, planned_catalog, digest
from srcs.Test_Seq_Generation.xml_metadata_selection import select_xml_metadata

KIND='stage3312_full_executor_preflight_v1'
EXPECTED_XML_SHA='265f0f877d097d201ac509364eae55349a1f2635085abdb2c77b452936639d11'


def utc():return datetime.now(timezone.utc).isoformat()


def atomic_json(path, data):
    path=Path(path)
    temp=path.with_name(path.name+'.tmp')
    with temp.open('w',encoding='utf-8') as f:
        json.dump(data,f,sort_keys=True,indent=2)
        f.write('\n');f.flush();os.fsync(f.fileno())
    temp.replace(path)


def source_fingerprint():
    """All code/config/seed inputs: no timestamp, key file, or local Git metadata."""
    paths=[]
    for folder in ('srcs','scripts','libs'):
        paths += [p for p in (ROOT/folder).rglob('*.py') if '__pycache__' not in p.parts]
    paths += list((ROOT/'config').rglob('*.json'))
    paths += list((ROOT/'data/sem_seed').glob('*.json'))
    paths += list((ROOT/'data/sem_seed').glob('*.xml'))
    paths += [ROOT/'project_paths.py']
    h=hashlib.sha256()
    for p in sorted(set(paths),key=lambda p:p.relative_to(ROOT).as_posix()):
        if not p.is_file():raise ValueError('Missing source input: '+str(p))
        name=p.relative_to(ROOT).as_posix().encode('utf-8')
        h.update(len(name).to_bytes(4,'big'));h.update(name)
        h.update(bytes.fromhex(digest(p)))
    return h.hexdigest()


def frozen_inputs(schedule_dir, *, require_607=False):
    """Check every original candidate and manifest, without running Bluetooth."""
    directory=Path(schedule_dir).expanduser().resolve()
    schedule,plan,manifests=inspect_schedule(directory)
    from scripts import plan_stage33_mutations as _planner
    cfg=json.loads(_planner.CONFIG.read_text())
    configured=_planner.resolve_config_path(cfg['semfuzz']['xml_file_path'],cfg['llm']['model_provider'])
    selected=select_xml_metadata(str(configured))
    if selected.source!='explicit_development_override':
        raise ValueError('STOP: explicit augmented XML override required')
    if selected.sha256!=EXPECTED_XML_SHA:
        raise ValueError('STOP: reviewed augmented XML not explicitly selected (SHA256 mismatch)')
    if os.environ.get('BSFUZZ_XML_SHA256') != EXPECTED_XML_SHA:
        raise ValueError('STOP: export exact BSFUZZ_XML_SHA256 and BSFUZZ_XML_PATH')
    expected,expected_batches,states,fields=make_schedule(plan,seed=schedule['seed'],budget=schedule['case_budget'])
    if (expected['selected_cases']!=schedule['selected_cases'] or
        expected['candidate_count']!=schedule['candidate_count'] or
        len(expected_batches)!=len(manifests) or
        schedule['authenticated_state_replay_authorized_count']!=0):
        raise ValueError('Selected candidates or source policy differ from recomputed original inventory')
    if (expected['original_field_occurrences_total']!=4149 or
        expected['field_static_eligible_occurrences']!=517 or
        expected['original_state_seeds_total']!=350 or
        expected['fresh_link_exact_original_state_eligible']!=90 or
        expected['state_requires_auth_or_other_review']!=260 or
        expected['candidate_count']!=607):
        raise ValueError('Canonical 517+90/260 inventory changed')
    if require_607 and (schedule['case_budget']!=607 or len(manifests)!=38):
        raise ValueError('Full candidate preflight requires EXACT 607 cases and 38 batches')
    if schedule.get('reference_model')!='LE_SC_pairing_union_v1':
        raise ValueError('Reference model changed; review required')
    return {
        'schedule_dir':str(directory),'schedule_sha256':digest(directory/'schedule.json'),
        'plan_dir':str(plan),'plan_summary_sha256':digest(plan/'summary.json'),
        'source_fingerprint':source_fingerprint(),
        'xml_sha256':selected.sha256,
        'seed':schedule['seed'],'selected_candidates':schedule['case_budget'],
        'full_inventory_candidates':607,'batches':len(manifests),
        'manifest_sha256':{p.name:digest(p) for p in manifests},
        'blocked_authenticated_state_sequences':260,
        'authorized_authenticated_state_sequences':0,
        'pairing_reference_model':schedule['reference_model']
    },manifests,plan


def validate_receipt(schedule_dir, receipt_path, *, require_607=False):
    """Fail closed if even one input or completed batch differs from the receipt."""
    p=Path(receipt_path).expanduser().resolve()
    receipt=json.loads(p.read_text(encoding='utf-8'))
    if receipt.get('kind')!=KIND or receipt.get('status')!='COMPLETE_OFFLINE_EXECUTOR_PREFLIGHT':
        raise ValueError('Preflight receipt incomplete or unrecognized')
    frozen,manifests,_=frozen_inputs(schedule_dir,require_607=require_607)
    if receipt.get('frozen_inputs')!=frozen:
        raise ValueError('Preflight receipt stale: source/schedule/XML/plan changed')
    rows=receipt.get('batches')
    if not isinstance(rows,list) or len(rows)!=len(manifests):
        raise ValueError('Preflight receipt missing batch records')
    for row,pth in zip(rows,manifests):
        transcript=p.parent/f'{pth.stem}_PRIVATE.log'
        if not transcript.is_file() or digest(transcript)!=row.get('transcript_sha256'):
            raise ValueError('Preflight transcript missing or changed: '+pth.name)
        if (row.get('name')!=pth.name or row.get('manifest_sha256')!=digest(pth) or
            row.get('returncode')!=0 or row.get('gate')!='READY_OFFLINE' or
            row.get('verified_cases')!=len(json.loads(pth.read_text())['cases'])):
            raise ValueError('Incomplete or altered batch preflight evidence: '+pth.name)
    if sum(row['verified_cases'] for row in rows)!=frozen['selected_candidates']:
        raise ValueError('Receipt does not account for each scheduled candidate')
    return {'receipt_sha256':digest(p),'verified_candidates':frozen['selected_candidates'],
            'verified_batches':len(manifests),'frozen_inputs':frozen}


def extract_gate(stdout, *, case_count, manifest_sha):
    marker='STAGE 3.3.8 BSFUZZER INTEGRATED PASSKEY EXECUTION'
    pos=stdout.find(marker)
    if pos<0:raise ValueError('Original integrated preflight not invoked')
    start=stdout.find('{',pos+len(marker))
    if start<0:raise ValueError('No executor plan JSON')
    doc,_=json.JSONDecoder().raw_decode(stdout[start:])
    checks=doc.get('cases')
    if (doc.get('manifest_sha256')!=manifest_sha or
        doc.get('case_count')!=case_count or not isinstance(checks,list) or
        len(checks)!=case_count or any(x.get('status')!='READY_OFFLINE_ONLY' for x in checks)):
        raise ValueError('Executor did not verify EXACT manifest/case count and each case status')
    if not re.search(r'^GATE: READY OFFLINE \(NO BLUETOOTH / NO LLM / NO MUTATION SEND\)\s*$',stdout,re.M):
        raise ValueError('Original executor did not produce its explicit NO BLE READY gate')
    return 'READY_OFFLINE'


def run_all(schedule_dir,out_dir,*,timeout_per_batch=240,resume=False,require_607=True):
    inputs,manifests,plan=frozen_inputs(schedule_dir,require_607=require_607)
    out=Path(out_dir).expanduser().resolve()
    if out==ROOT or ROOT in out.parents:raise ValueError('Output must be outside repository')
    report_path=out/'preflight_summary.json'
    if resume:
        if not report_path.is_file():raise ValueError('No existing preflight report to resume')
        report=json.loads(report_path.read_text())
        if report.get('kind')!=KIND or report.get('frozen_inputs')!=inputs:
            raise ValueError('Resume refused: inputs changed')
        if report['status']=='COMPLETE_OFFLINE_EXECUTOR_PREFLIGHT':
            validate_receipt(schedule_dir,report_path,require_607=require_607)
            return report_path
        if report['status'] not in ('RUNNING','INTERRUPTED'):
            raise ValueError('Failed batch cannot be silently retried; start a NEW preflight')
    else:
        if out.exists():raise ValueError('Output already exists; use NEW directory or explicit --resume')
        os.umask(0o077);out.mkdir(parents=True,mode=0o700)
        report={'kind':KIND,'status':'RUNNING','created_utc':utc(),
                'frozen_inputs':inputs,'batches':[],
                'policy':{'offline_only':True,'no_retries':True,'no_source_modifications':True,
                          'candidate_total_is_static_not_executed':True,'RF_delivery':'NOT_PROVEN',
                          'spec_verdict':'NOT_EVALUATED','comparison':'NOT_PERFORMED'}}
        atomic_json(report_path,report)
    finished={r['name']:r for r in report['batches']}
    for position,manifest in enumerate(manifests,1):
        if manifest.name in finished:
            row=finished[manifest.name]
            transcript=out/f'{manifest.stem}_PRIVATE.log'
            if (row.get('gate')!='READY_OFFLINE' or row.get('manifest_sha256')!=digest(manifest) or
                not transcript.is_file() or row.get('transcript_sha256')!=digest(transcript)):
                raise ValueError('Saved batch result cannot be reused: '+manifest.name)
            print('PREFLIGHT',position,'/',len(manifests),'previously verified:',manifest.name,flush=True)
            continue
        count=len(json.loads(manifest.read_text())['cases'])
        command=[sys.executable,'-u',str(ROOT/'srcs/ble_fuzzing.py'),
                 '--passkey-integrated','--plan','--manifest',str(manifest),
                 '--plan-dir',str(plan),'--max-cases',str(count)]
        logfile=out/f'{manifest.stem}_PRIVATE.log'
        print('PREFLIGHT',position,'/',len(manifests),'cases=',count,flush=True)
        start=time.monotonic()
        try:
            result=subprocess.run(command,cwd=ROOT,env=os.environ.copy(),
                                  stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                  text=True,errors='replace',timeout=timeout_per_batch,check=False)
            output=result.stdout or ''
            logfile.write_text(output,encoding='utf-8')
            if result.returncode!=0:raise ValueError('Executor return code '+str(result.returncode))
            gate=extract_gate(output,case_count=count,manifest_sha=digest(manifest))
            row={'name':manifest.name,'manifest_sha256':digest(manifest),
                 'verified_cases':count,'gate':gate,'returncode':0,
                 'duration_seconds':round(time.monotonic()-start,3),
                 'transcript_sha256':digest(logfile),'reviewed_utc':utc()}
            report['batches'].append(row);atomic_json(report_path,report)
        except (ValueError,subprocess.TimeoutExpired,OSError) as exc:
            report['status']='STOPPED_PREFLIGHT_FAILURE';report['stop_reason']=manifest.name+': '+str(exc)
            report['stopped_utc']=utc();atomic_json(report_path,report)
            print('GATE: STOP / '+report['stop_reason'],file=sys.stderr,flush=True)
            return report_path
    report['status']='COMPLETE_OFFLINE_EXECUTOR_PREFLIGHT';report['completed_utc']=utc()
    report['verified_candidate_count']=sum(x['verified_cases'] for x in report['batches'])
    atomic_json(report_path,report)
    validate_receipt(schedule_dir,report_path,require_607=require_607)
    print('GATE: FULL '+str(inputs['selected_candidates'])+' OFFLINE EXECUTOR PREFLIGHT PASS / NO BLE',flush=True)
    return report_path


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--schedule-dir',required=True,type=Path)
    p.add_argument('--out-dir',type=Path)
    p.add_argument('--audit-only',action='store_true')
    p.add_argument('--resume',action='store_true')
    p.add_argument('--verify-receipt',type=Path)
    p.add_argument('--timeout-per-batch',type=int,default=240)
    p.add_argument('--allow-partial-budget',action='store_true',help='Development only; not the 607-candidate audit')
    a=p.parse_args(argv)
    try:
        if a.audit_only:
            frozen,_,_=frozen_inputs(a.schedule_dir,require_607=not a.allow_partial_budget)
            print(json.dumps(frozen,indent=2));print('GATE: STATIC INVENTORY MATCH / EXECUTORS NOT YET PREFLIGHTED')
            return 0
        if a.verify_receipt:
            result=validate_receipt(a.schedule_dir,a.verify_receipt,require_607=not a.allow_partial_budget)
            print(json.dumps(result,indent=2));print('GATE: VERIFIED REUSABLE OFFLINE PREFLIGHT RECEIPT')
            return 0
        if not a.out_dir:raise ValueError('Provide --out-dir for full executor preflight')
        if not 10<=a.timeout_per_batch<=900:raise ValueError('Batch preflight timeout must be 10..900 seconds')
        path=run_all(a.schedule_dir,a.out_dir,timeout_per_batch=a.timeout_per_batch,
                     resume=a.resume,require_607=not a.allow_partial_budget)
        content=json.loads(path.read_text())
        print('PREFLIGHT_REPORT='+str(path))
        return 0 if content['status']=='COMPLETE_OFFLINE_EXECUTOR_PREFLIGHT' else 2
    except KeyboardInterrupt:
        print('GATE: INTERRUPTED; no success claim',file=sys.stderr);return 130
    except (ValueError,OSError,TypeError,KeyError,Stage339BatchError) as exc:
        print('GATE: STOP BEFORE BLE: '+str(exc),file=sys.stderr);return 2

if __name__=='__main__':sys.exit(main())
