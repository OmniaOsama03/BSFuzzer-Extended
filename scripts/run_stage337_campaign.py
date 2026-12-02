#!/usr/bin/env python3
"""Human-gated development mini-campaign over ALREADY reviewed original mutations.

No generation, seed substitution, fallback XML, changed pairing masks, model calls,
or metric denominators. Exactly the manifest's order, one fresh connection per
case, separate private evidence, and mandatory independent ESP32 address check
BEFORE the next case. This is NOT a final unattended experiment engine.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from run_stage335_validation import case_by_name, args_for
from review_stage336_hardware import preflight_one, verify_saved_run, VerificationError
from run_stage337_state import select_state
from review_stage337_state import review as review_state_run
from review_stage337_phase3 import review as review_phase3_followup


class CampaignError(ValueError):
    pass


def reviewed_manifest(path):
    path = Path(path).expanduser().resolve()
    raw = path.read_bytes()
    data = json.loads(raw)
    if type(data) is not dict or set(data) != {'schema_version','cases'} or data['schema_version'] != 1:
        raise CampaignError('manifest must have schema_version=1 and cases only')
    cases = data['cases']
    if type(cases) is not list or not 1 <= len(cases) <= 10:
        raise CampaignError('one to ten explicitly enumerated cases required')
    for position, case in enumerate(cases, start=1):
        if type(case) is not dict:
            raise CampaignError(f'case {position} must be an object')
        if set(case) == {'field_case'}:
            if type(case['field_case']) is not str:
                raise CampaignError('field_case must be a name')
            case_by_name(case['field_case'])
        elif set(case) == {'field_case', 'followup_identity_address'}:
            if (case['field_case']!='phase3_irk' or
                    case['followup_identity_address'] is not True):
                raise CampaignError('only phase3_irk authorizes explicit Identity Address followup')
            case_by_name(case['field_case'])
        elif set(case) == {'state_seed_index_1_based'}:
            if type(case['state_seed_index_1_based']) is not int:
                raise CampaignError('state index must be an integer')
        else:
            raise CampaignError('case must contain exactly field_case OR state_seed_index_1_based')
    return path, data, hashlib.sha256(raw).hexdigest()


def preflight_cases(data, *, plan_dir):
    result=[]
    for index, case in enumerate(data['cases'],start=1):
        if 'field_case' in case:
            selected=case_by_name(case['field_case'])
            info=preflight_one(selected,plan_dir)
            if case.get('followup_identity_address') is True:
                # Do not infer authorization from ordinary IRK readiness: require
                # the actual updated Stage3.3.4 opt-in CLI to accept its flag.
                command=args_for(selected,plan_dir=plan_dir,stage_timeout=8,
                                 observe_seconds=8,live=False)
                command.append('--phase3-followup-address')
                completed=subprocess.run(command,cwd=str(ROOT),env=os.environ.copy(),
                                         stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                         text=True,check=False)
                if (completed.returncode != 0 or
                        '"phase3_followup_address_enabled": true' not in completed.stdout or
                        '"active_xml_precheck": "ready"' not in completed.stdout):
                    raise CampaignError('explicit Phase3 Identity Address offline preflight failed; no BLE')
            result.append({'manifest_case':index,'kind':'field',
                           'approved_phase3_identity_address_followup':case.get('followup_identity_address') is True,
                           **info})
        else:
            source=select_state(plan_dir=plan_dir,state_index=case['state_seed_index_1_based'])
            result.append({'manifest_case':index,'kind':'state_early',
                'state_seed_index_1_based':case['state_seed_index_1_based'],
                'original_tokens':source['original_tokens'],
                'source_state_sha256':source['source_seed_sha256'],
                'status':'READY_OFFLINE_ONLY',
                'important_limit':'fresh_link_only_not_authenticated_passkey_state'})
    return result


def _write_event(file, event):
    file.write(json.dumps(event,sort_keys=True)+'\n')
    file.flush()
    os.fsync(file.fileno())


def _run_case(command, private_log):
    """Stream an interactive child immediately; preserve its exact result path.

    Stage 3.3.8b launches an interactive Passkey Entry probe as a subprocess.
    Its input('Enter the 6-digit passkey ...') prompt contains no newline.
    The inherited `for line in process.stdout` reader therefore hid the prompt,
    leaving the operator unaware that the probe was waiting for input.

    Forward *available bytes*, not complete lines. PYTHONUNBUFFERED keeps the
    child's writes prompt-visible. This changes ONLY terminal/log forwarding;
    it never supplies a passkey, edits a mutation, retries a packet or alters
    Bluetooth/cryptographic state. Standard input remains the operator's TTY.
    """
    import codecs
    lines=[]
    pending=''
    # No newline added to prompt; preserve output exactly as emitted.
    env=os.environ.copy()
    env['PYTHONUNBUFFERED']='1'
    with open(private_log,'w',encoding='utf-8') as f:
        os.chmod(private_log,0o600)
        process=subprocess.Popen(command,cwd=str(ROOT),env=env,
                                 stdin=None,stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT,bufsize=0)
        decoder=codecs.getincrementaldecoder('utf-8')(errors='replace')

        def forward(text):
            nonlocal pending
            if not text:
                return
            print(text,end='',flush=True)
            f.write(text)
            f.flush()
            pending += text
            while '\n' in pending:
                line,pending=pending.split('\n',1)
                lines.append(line.strip())

        try:
            while True:
                data=process.stdout.read(4096)
                if not data:
                    break
                forward(decoder.decode(data))
            forward(decoder.decode(b'',final=True))
            if pending:
                lines.append(pending.strip())
        except BaseException:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            raise
        finally:
            process.stdout.close()
        returncode=process.wait()
    paths=[line[len('PROBE_RESULT='):] for line in lines if line.startswith('PROBE_RESULT=')]
    if len(paths)!=1:
        raise CampaignError('exactly one PROBE_RESULT required; preserve private log')
    saved=Path(paths[0]).resolve()
    root=(Path.home()/'bsfuzzer_verification').resolve()
    if root not in saved.parents or saved.name != 'probe_result.json' or not saved.is_file():
        raise CampaignError('result path outside expected private verification tree')
    return returncode,saved


def _review_result(case, plan_dir, saved_result, esp32_address):
    run_dir=saved_result.parent
    if 'field_case' in case:
        chosen=case_by_name(case['field_case'])
        if case.get('followup_identity_address') is True:
            review=review_phase3_followup(run_dir,esp32_address=esp32_address)
            if (review.get('host_mechanism')!='PASS' or
                    review.get('device_address_correlation')!='MATCH'):
                raise CampaignError('Phase3 followup host/address gate not verified')
            return review
        review=verify_saved_run(chosen,run_dir,esp32_address=esp32_address)
        if review.get('host_mechanism')!='PASS' or review.get('device_address_correlation')!='MATCH':
            raise CampaignError('field host or external address review not verified')
        return review
    reviewed=review_state_run(run_dir,esp32_address=esp32_address)
    if (reviewed['host_mechanism']!='PASS' or
            reviewed['device_address_correlation']!='MATCH'):
        raise CampaignError('state host or external address review not verified')
    return reviewed


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan',action='store_true')
    mode.add_argument('--live',action='store_true')
    parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--plan-dir',type=Path,required=True)
    parser.add_argument('--max-cases',type=int,default=1)
    parser.add_argument('--ack-live-campaign',action='store_true')
    parser.add_argument('--ack-multiple-cases',action='store_true')
    args=parser.parse_args(argv)
    try:
        manifest,data,manifest_hash=reviewed_manifest(args.manifest)
        if args.max_cases!=len(data['cases']):
            raise CampaignError('explicit --max-cases must equal manifest case count; no truncation')
        if len(data['cases'])>1 and not args.ack_multiple_cases and args.live:
            raise CampaignError('multi-case live execution requires --ack-multiple-cases')
        checked=preflight_cases(data,plan_dir=args.plan_dir)
    except (OSError,ValueError,KeyError,TypeError,VerificationError) as exc:
        print('GATE: STOP / NO BLE: '+str(exc))
        return 2
    print('STAGE 3.3.7 REVIEWED DEVELOPMENT CAMPAIGN — NO NEW GENERATION')
    print(json.dumps({'manifest':str(manifest),'manifest_sha256':manifest_hash,
        'selected_count':len(checked),'cases':checked,
        'policy':{'source':'exact_existing_original_mutations_only',
                  'order':'manifest_as_written_no_reordering',
                  'connection':'fresh_per_case',
                  'after_each':'manual_external_ESP32_address_review_mandatory',
                  'stop':'first_setup_send_review_or_address_failure',
                  'post_mutation':'original_individual_probe_policy_or_manifest_explicit_phase3_address_followup',
                  'final_experiment':'NOT_AUTHORIZED',
                  'spec_validation':'NOT_EVALUATED'}},indent=2),flush=True)
    if args.plan:
        print('GATE: READY OFFLINE; no Bluetooth, no cases transmitted.')
        return 0
    if not args.ack_live_campaign:
        parser.error('Use --ack-live-campaign to execute explicitly reviewed cases')
    os.umask(0o077)
    out=Path.home()/'bsfuzzer_verification'/(
        'stage337_campaign_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    (out/'manifest_snapshot.json').write_text(json.dumps({
        'manifest_sha256':manifest_hash,'original_manifest':data,
        'preflight':checked},indent=2)+'\n')
    print('CAMPAIGN_DIR='+str(out),flush=True)
    with (out/'events.jsonl').open('w',encoding='utf-8') as event_file:
        for index,entry in enumerate(data['cases'],start=1):
            now=datetime.now(timezone.utc).isoformat()
            event={'case_number':index,'requested_case':entry,
                   'time_utc':now,'status':'started',
                   'spec_validation':'NOT_EVALUATED','air_delivery':'NOT_PROVEN'}
            _write_event(event_file,event)
            if 'field_case' in entry:
                selected=case_by_name(entry['field_case'])
                command=args_for(selected,plan_dir=args.plan_dir,
                    stage_timeout=8,observe_seconds=8,live=True)
                if entry.get('followup_identity_address') is True:
                    command.append('--phase3-followup-address')
            else:
                command=[sys.executable,str(ROOT/'scripts/run_stage337_state.py'),
                    '--live','--ack-one-live-state','--plan-dir',str(args.plan_dir),
                    '--state-index',str(entry['state_seed_index_1_based'])]
            # Explicit 240 s GNU timeout: a hung RF/driver attempt cannot trap
            # the entire campaign indefinitely. Nonzero exit stops the batch.
            command=['timeout','--signal=INT','--kill-after=15s','240s']+command
            try:
                code,saved=_run_case(command,out/f'case_{index:02d}_PRIVATE.log')
                event.update({'exit_code':code,'probe_result_path':str(saved)})
                if code!=0:
                    raise CampaignError(f'probe exit code {code}; stopping remaining cases')
                addr=input('ESP32 central address independently observed for THIS case (blank stops): ').strip()
                if not addr:
                    raise CampaignError('device address unconfirmed; stop campaign')
                review=_review_result(entry,args.plan_dir,saved,addr)
                event.update({'review':review,'status':'host_pass_address_correlated'})
                _write_event(event_file,event)
                print('GATE: CASE',index,'PASS HOST AND ADDRESS; NO SPEC VERDICT',flush=True)
            except (OSError,ValueError,KeyError,KeyboardInterrupt) as exc:
                event.update({'status':'stopped_no_further_cases',
                              'failure_reason':type(exc).__name__+': '+str(exc)})
                _write_event(event_file,event)
                print('GATE: STOP / remaining cases NOT RUN:',event['failure_reason'],flush=True)
                return 2
    print('CAMPAIGN: ALL MANIFEST CASES HOST REVIEWED AND ADDRESS CORRELATED; NO SPEC VERDICT')
    return 0


if __name__=='__main__':
    sys.exit(main())
