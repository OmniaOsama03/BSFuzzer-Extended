#!/usr/bin/env python3
"""Stage 3.3.8b: Passkey campaign preflight/CLI, actual live loop in Fuzz_Session.

This is an INTEGRATION of the independently hardware-tested Stage3.3.3/.4
field executors and the Stage3.3.7 conservative original-state executor.
There is NO new pairing stack, no seed generator, no automatic protocol repair,
no LLM/oracle invocation, and no state-coverage denominator in this module.

The manifest enumerates EXACT original seed indices and exact Passkey rounds.
Preflight verifies every case before any BLE interaction. Each case uses a fresh
connection, has its own private source-stamped evidence, and is independently
reviewed before the next is attempted. Device-side evidence is a full ESP32 log
LINE (not a passkey and not just a typed address); the event class is retained.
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT)]

from run_stage335_validation import Case, args_for, STAGE333_TARGETS
from run_stage337_state import select_state
from run_stage337_campaign import _run_case, _write_event
from review_stage336_hardware import preflight_one, verify_saved_run
from review_stage337_state import review as review_state_run
from review_stage337_phase3 import review as review_phase3_followup
import plan_stage33_mutations as planner
import review_stage33_execution as reviewer


class IntegrationError(ValueError):
    pass


# These are the ONLY SMP payload layouts that the existing, reviewed one-case
# probes implement. Not all original seeds match them; nonmatching ones BLOCK.
TARGETS = {
    'request_iocap': ('pairing_request_pkt', 'SM_Pairing_Request', 'iocap', 1, False),
    'request_oob': ('pairing_request_pkt', 'SM_Pairing_Request', 'oob', 1, False),
    'request_authentication': ('pairing_request_pkt', 'SM_Pairing_Request', 'authentication', 1, False),
    'request_key_size': ('pairing_request_pkt', 'SM_Pairing_Request', 'max_key_size', 1, False),
    'request_initiator_keys': ('pairing_request_pkt', 'SM_Pairing_Request', 'initiator_key_distribution', 1, False),
    'request_responder_keys': ('pairing_request_pkt', 'SM_Pairing_Request', 'responder_key_distribution', 1, False),
    'public_key_x': ('pairing_public_key_pkt', 'SM_Public_Key', 'key_x', 32, False),
    'public_key_y': ('pairing_public_key_pkt', 'SM_Public_Key', 'key_y', 32, False),
    'confirm': ('pairing_confirm_pkt', 'SM_Confirm', 'confirm', 16, True),
    'random': ('pairing_random_pkt', 'SM_Random', 'random', 16, True),
    'dhkey_check': ('pairing_dhkey_check_pkt', 'SM_DHKey_Check', 'dhkey_check', 16, False),
    'phase3_identity_irk': ('identity_information_pkt', 'SM_Identity_Information', 'irk', 16, False),
}
CONTINUATIONS = ('stop', 'one_original_random', 'one_original_identity_address')
MAX_CASES = 16  # safeguard for development batches; NOT an experimental budget
MAC = r'([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})'
MAC_RE = re.compile(r'^' + MAC + r'$')


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_manifest(path: Path):
    path = Path(path).expanduser().resolve()
    raw = path.read_bytes()
    data = json.loads(raw)
    if type(data) is not dict or set(data) != {'schema_version', 'cases'} or data['schema_version'] != 2:
        raise IntegrationError('Stage338 manifest requires EXACT schema_version=2 and cases')
    cases = data['cases']
    if type(cases) is not list or not 1 <= len(cases) <= MAX_CASES:
        raise IntegrationError('Specify 1..16 explicitly reviewed cases; no implicit truncation')
    for i, case in enumerate(cases, 1):
        if type(case) is not dict or 'kind' not in case:
            raise IntegrationError(f'Case {i}: case must be an object with kind')
        if case['kind'] == 'field':
            allowed = {'kind', 'target', 'seed_index_1_based', 'round_1_based', 'continuation'}
            if not set(case) <= allowed or not {'kind', 'target', 'seed_index_1_based'} <= set(case):
                raise IntegrationError(f'Case {i}: invalid field keys')
            if case['target'] not in TARGETS:
                raise IntegrationError(f'Case {i}: target not supported by existing probe')
            if type(case['seed_index_1_based']) is not int or case['seed_index_1_based'] <= 0:
                raise IntegrationError(f'Case {i}: positive 1-based original seed index required')
            round_num = case.get('round_1_based')
            if TARGETS[case['target']][4]:
                if type(round_num) is not int or not 1 <= round_num <= 20:
                    raise IntegrationError(f'Case {i}: target requires exact Passkey round 1..20')
            elif 'round_1_based' in case:
                raise IntegrationError(f'Case {i}: non-round target must omit round_1_based')
            continuation = case.get('continuation', 'stop')
            if continuation not in CONTINUATIONS:
                raise IntegrationError(f'Case {i}: unknown continuation')
            if continuation == 'one_original_random' and case['target'] != 'confirm':
                raise IntegrationError(f'Case {i}: original Random followup only after Confirm')
            if continuation == 'one_original_identity_address' and case['target'] != 'phase3_identity_irk':
                raise IntegrationError(f'Case {i}: original Identity Address followup only after IRK')
        elif case['kind'] == 'original_state_early':
            if set(case) != {'kind', 'state_seed_index_1_based'} or type(case['state_seed_index_1_based']) is not int:
                raise IntegrationError(f'Case {i}: exact original early-state seed index required')
            if case['state_seed_index_1_based'] <= 0:
                raise IntegrationError(f'Case {i}: state index must be positive')
        else:
            raise IntegrationError(f'Case {i}: unknown kind; authenticated-state mapping NOT inferred')
    return path, data, sha(raw)


def original_fields():
    cfg = json.loads(planner.CONFIG.read_text())
    source = planner.resolve_config_path(cfg['semfuzz']['field_seed_file_path'], cfg['llm']['model_provider'])
    return source, json.loads(source.read_text(encoding='utf-8'))


def selected_field(case, *, verified, seeds):
    target = case['target']
    packet, layer, field, size, is_round = TARGETS[target]
    index = case['seed_index_1_based']
    originals = seeds.get(packet, ())
    if index > len(originals):
        raise IntegrationError(f'{target}: seed {index} outside original {packet} inventory')
    original = originals[index-1]
    if type(original) is not list or len(original) != 4 or original[:3] != [packet, layer, field]:
        raise IntegrationError(f'{target}: original seed label/field NOT supported, no substitute permitted')
    try:
        value = bytes.fromhex(original[3])
    except (ValueError, TypeError) as exc:
        raise IntegrationError(f'{target}: invalid original seed hex') from exc
    if len(value) != size:
        raise IntegrationError(f'{target}: original seed length is {len(value)}, requires {size}; no repair')
    round_num = case.get('round_1_based')
    if target != 'phase3_identity_irk':
        rows = [r for r in verified['field_rows']
                if r['selected_packet_key'] == packet
                and r['seed_index_1_based'] == index
                and r['round_1_based'] == round_num
                and r['mutation_unmodified'] == original]
        if len(rows) != 1:
            raise IntegrationError(f'{target}: no unique original planner occurrence')
    else:
        inv = [x for x in verified['unused'] if x['packet'] == packet]
        if len(inv) != 1 or inv[0]['seed_entries'] != len(originals):
            raise IntegrationError('Phase3 seed is not in the reviewed original inventory')
    followup = case.get('continuation', 'stop')
    tag = f"stage338_{target}_{index}_{round_num if is_round else 'none'}"
    chosen = Case(tag, target, index, round_num,
                  'original dataset; manually scheduled',
                  'development host mechanism only; no specification verdict',
                  confirm_followup=(followup == 'one_original_random'))
    catalog = {chosen.name: {'original_seed': original}}
    return chosen, catalog


def preflight_manifest(manifest, plan_dir, *, runner=subprocess.run):
    """All-or-nothing offline check: one blocked selection blocks EVERY live send."""
    verified = reviewer.inspect(Path(plan_dir))
    seed_file, seeds = original_fields()
    if sha(seed_file.read_bytes()) != verified['summary']['input_sha256'][str(seed_file.relative_to(ROOT))]:
        raise IntegrationError('Original field seeds changed after planner was generated')
    rows = []
    for i, case in enumerate(manifest['cases'], 1):
        if case['kind'] == 'original_state_early':
            plan = select_state(plan_dir=plan_dir, state_index=case['state_seed_index_1_based'])
            rows.append({'position':i, 'kind':'original_state_early',
                         'original_state_index':case['state_seed_index_1_based'],
                         'source_sha256':plan['source_seed_sha256'],
                         'original_tokens':plan['original_tokens'],
                         'status':'READY_OFFLINE_ONLY',
                         'coverage':'AUTHENTICATED_PASSKEY_NOT_ESTABLISHED'})
            continue
        chosen, catalog = selected_field(case, verified=verified, seeds=seeds)
        checked = preflight_one(chosen, plan_dir, catalog=catalog, run=runner)
        continuation = case.get('continuation', 'stop')
        if continuation == 'one_original_identity_address':
            cmd = args_for(chosen, plan_dir=Path(plan_dir), stage_timeout=8,
                           observe_seconds=8, live=False)
            cmd.append('--phase3-followup-address')
            out = runner(cmd, cwd=str(ROOT), env=os.environ.copy(), text=True,
                         capture_output=True, check=False)
            if (out.returncode != 0 or
                    '"phase3_followup_address_enabled": true' not in out.stdout or
                    '"active_xml_precheck": "ready"' not in out.stdout):
                raise IntegrationError('Phase3 original Identity Address followup not authorized by actual offline runner')
        rows.append({'position':i, 'kind':'field', 'target':chosen.target,
                     'original_seed_index':chosen.index, 'round':chosen.round,
                     'continuation':continuation, **checked})
    return rows


def parse_esp32_event_line(line):
    """Require a genuine-looking WHOLE device-monitor event, never an address alone.

    This is still operator-supplied evidence, not authenticated machine proof.
    A controller cleanup is identity evidence, NOT GATT connection confirmation.
    """
    line = line.strip()
    if len(line) > 1200 or not line:
        raise IntegrationError('Paste one nonempty ESP32 serial-monitor event line (no passkey)')
    forms = (
        ('application_connected', re.compile(r'\bSEC_GATTS_DEMO:\s+Connected,.*?\bremote\s+' + MAC + r'\b',re.I)),
        ('application_auth_event', re.compile(r'\bSEC_GATTS_DEMO:\s+Authentication complete,.*?\baddr\s+' + MAC + r'\b',re.I)),
        ('controller_cleanup_only', re.compile(r'\bBT_BTM:\s+Deleting unpaired device\s+' + MAC + r'\b',re.I)),
        ('application_disconnected', re.compile(r'\bSEC_GATTS_DEMO:\s+Disconnected,\s+remote\s+' + MAC + r'\b',re.I)),
    )
    for event_kind, pattern in forms:
        match = pattern.search(line)
        if match:
            return {'event_kind':event_kind, 'device_observed_central_address':match.group(1).lower(),
                    'original_esp32_line':line, 'device_log_verified_by':'operator_pasted_line_not_independent_file_capture',
                    'application_connection_established':event_kind in ('application_connected', 'application_auth_event')}
    raise IntegrationError('Unrecognized ESP32 monitor line; use Connected / Authentication complete / Disconnected / Deleting unpaired device')


def review_one(case, saved, external_event, *, plan_dir, verified=None, seeds=None):
    addr = external_event['device_observed_central_address']
    if case['kind'] == 'original_state_early':
        reviewed = review_state_run(saved.parent, esp32_address=addr)
    else:
        if verified is None:
            verified = reviewer.inspect(Path(plan_dir))
        if seeds is None:
            _, seeds = original_fields()
        chosen, catalog = selected_field(case, verified=verified, seeds=seeds)
        if case.get('continuation') == 'one_original_identity_address':
            reviewed = review_phase3_followup(saved.parent, esp32_address=addr)
            if reviewed.get('host_mechanism') != 'PASS' or reviewed.get('device_address_correlation') != 'MATCH':
                raise IntegrationError('Phase3 host/identity review failed')
        else:
            reviewed = verify_saved_run(chosen, saved.parent, esp32_address=addr, catalog=catalog)
    if reviewed.get('host_mechanism') != 'PASS' or reviewed.get('device_address_correlation') != 'MATCH':
        raise IntegrationError('Host execution or independently supplied ESP32 identity failed review')
    return reviewed


def command_for(case, *, plan_dir, stage_timeout, observe_seconds):
    if case['kind'] == 'original_state_early':
        return [sys.executable, str(ROOT/'scripts/run_stage337_state.py'), '--live',
                '--ack-one-live-state','--plan-dir',str(plan_dir),
                '--state-index',str(case['state_seed_index_1_based']),
                '--observe-seconds',str(observe_seconds)]
    verified = reviewer.inspect(Path(plan_dir))
    _, seeds = original_fields()
    chosen, _ = selected_field(case, verified=verified, seeds=seeds)
    cmd = args_for(chosen, plan_dir=Path(plan_dir), stage_timeout=stage_timeout,
                   observe_seconds=observe_seconds, live=True)
    if case.get('continuation') == 'one_original_identity_address':
        cmd.append('--phase3-followup-address')
    return cmd


def run_live(manifest, *, manifest_path, manifest_sha, plan_dir, checked,
             stage_timeout, observe_seconds, response_input=input,
             child_runner=_run_case):
    # This is NOT an automatic final experiment; explicit operator evidence is
    # required before proceeding to the next case. No retry on STOP.
    os.umask(0o077)
    out = Path.home()/'bsfuzzer_verification'/(
        'stage338_integrated_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    snapshot = {'schema_version':2, 'manifest_sha256':manifest_sha,
                'manifest_original':manifest, 'manifest_path':str(manifest_path),
                'plan_dir':str(Path(plan_dir).resolve()),
                'plan_summary_sha256':sha((Path(plan_dir)/'summary.json').read_bytes()),
                'xml_path':os.environ.get('BSFUZZ_XML_PATH'),
                'xml_sha256':os.environ.get('BSFUZZ_XML_SHA256'),
                'source_code_sha256':{
                    'srcs/ble_fuzzing.py':sha((ROOT/'srcs/ble_fuzzing.py').read_bytes()),
                    'scripts/run_stage338_integrated.py':sha((ROOT/'scripts/run_stage338_integrated.py').read_bytes())},
                'configuration':{'stage_timeout':stage_timeout,'observe_seconds':observe_seconds},
                'preflight':checked,
                'limits':{'final_experiment':False,'new_generation':False,
                          'authenticated_state_sequences':False,
                          'on_air_delivery_proven':False,'spec_verdict':'NOT_EVALUATED'}}
    (out/'manifest_snapshot.json').write_text(json.dumps(snapshot,indent=2)+'\n')
    print('CAMPAIGN_DIR='+str(out),flush=True)
    summary={'total_requested':len(manifest['cases']), 'cases_started':0,
             'cases_host_pass':0, 'cases_device_identity_correlated':0,
             'not_started':len(manifest['cases']), 'stopped':False,
             'stop_reason':None,'spec_verdict':'NOT_EVALUATED',
             'coverage':'NOT_COMPUTED', 'air_delivery':'NOT_PROVEN'}
    def store_summary():
        summary['completed_utc']=datetime.now(timezone.utc).isoformat()
        (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    with (out/'events.jsonl').open('w', encoding='utf-8') as log:
        for i,case in enumerate(manifest['cases'],1):
            entry={'case_number':i,'manifest_case':case,
                   'status':'started','utc_time':datetime.now(timezone.utc).isoformat(),
                   'spec_verdict':'NOT_EVALUATED','air_delivery':'NOT_PROVEN'}
            summary['cases_started']+=1
            summary['not_started']-=1
            _write_event(log,entry)
            try:
                cmd = command_for(case, plan_dir=plan_dir, stage_timeout=stage_timeout,
                                  observe_seconds=observe_seconds)
                cmd = ['timeout','--signal=INT','--kill-after=15s','240s'] + cmd
                started = time.monotonic()
                code, result = child_runner(cmd, out/f'case_{i:03d}_PRIVATE.log')
                entry.update({'probe_result_path':str(result), 'probe_exit_code':code,
                              'probe_duration_ms':round((time.monotonic()-started)*1000,3)})
                if code != 0:
                    raise IntegrationError(f'Probe returned {code}; no further cases')
                # Host review BEFORE asking for human evidence; a malfunction
                # must not be disguised by a typed address that happens to match.
                if case['kind']=='original_state_early':
                    host=review_state_run(result.parent)
                elif case.get('continuation')=='one_original_identity_address':
                    host=review_phase3_followup(result.parent)
                else:
                    verified=reviewer.inspect(Path(plan_dir))
                    _, seeds=original_fields()
                    chosen,catalog=selected_field(case, verified=verified, seeds=seeds)
                    host=verify_saved_run(chosen,result.parent,catalog=catalog)
                if host.get('host_mechanism')!='PASS':
                    raise IntegrationError('Host mechanism verification failed')
                summary['cases_host_pass']+=1
                entry['host_review']=host
                _write_event(log,{**entry,'status':'host_pass_device_identity_pending'})
                print('\nCASE',i,'HOST PASS. Paste FULL ESP32 monitor event line for THIS attempt,',flush=True)
                print('e.g. SEC_GATTS_DEMO: Connected, conn_id 0, remote 11:22:33:44:55:66',flush=True)
                print('OR BT_BTM: Deleting unpaired device 11:22:33:44:55:66',flush=True)
                text=response_input('ESP32 event line (blank STOP; NOT the 123456 passkey): ')
                if not text.strip():
                    raise IntegrationError('External ESP32 identity evidence not supplied')
                evidence=parse_esp32_event_line(text)
                reviewed=review_one(case,result,evidence,plan_dir=plan_dir)
                entry.update({'device_identity_evidence':evidence,'review':reviewed,
                              'status':'host_pass_device_identity_correlated'})
                _write_event(log,entry)
                summary['cases_device_identity_correlated']+=1
                print('GATE: CASE',i,'HOST PASS + ESP32 IDENTITY EVENT CORRELATED;',
                      'NO SPECIFICATION VERDICT',flush=True)
                if evidence['event_kind']=='controller_cleanup_only':
                    print('NOTE: Controller cleanup is NOT proof of GATT Connected or authenticated Passkey state.',flush=True)
            except (Exception, KeyboardInterrupt) as exc:
                entry.update({'status':'stopped_no_further_cases',
                              'failure_reason':type(exc).__name__+': '+str(exc)})
                _write_event(log,entry)
                summary['stopped']=True
                summary['stop_reason']=entry['failure_reason']
                store_summary()
                print('GATE: STOP; remaining cases NOT RUN. Reason:',entry['failure_reason'],flush=True)
                print('CAMPAIGN_SUMMARY='+str(out/'summary.json'),flush=True)
                return 2
    store_summary()
    print('CAMPAIGN_SUMMARY='+str(out/'summary.json'),flush=True)
    print('CAMPAIGN: ALL SELECTED CASES HOST VERIFIED AND ESP32 IDENTITY EVENTS CORRELATED',flush=True)
    print('NO SPEC VERDICTS, ON-AIR DELIVERY PROOF, COVERAGE OR FINAL EXPERIMENT CLAIMED.',flush=True)
    return 0


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan',action='store_true',help='Full offline preflight; no Bluetooth or LLM')
    mode.add_argument('--live',action='store_true',help='Run explicitly selected development cases')
    ap.add_argument('--manifest',required=True,type=Path)
    ap.add_argument('--plan-dir',required=True,type=Path)
    ap.add_argument('--max-cases',required=True,type=int,
                    help='Must EQUAL number of entries; never silently truncate')
    ap.add_argument('--stage-timeout',type=float,default=8.0)
    ap.add_argument('--observe-seconds',type=float,default=8.0)
    # Stage339 unattended is explicit and records unverified device evidence
    # instead of requesting a manual paste after each mutation.
    ap.add_argument('--evidence-mode',choices=('manual','host_only','serial_file'),default='manual')
    ap.add_argument('--device-events-file',type=Path,
                    help='Append-only ESP32 serial monitor file mounted into Ubuntu')
    ap.add_argument('--unattended',action='store_true',
                    help='Opt-in owned fixed-passkey ESP32 development mode; no operator input')
    ap.add_argument('--ack-live-campaign',action='store_true')
    ap.add_argument('--ack-multiple-cases',action='store_true')
    args=ap.parse_args(argv)
    try:
        path,manifest,manifest_hash=load_manifest(args.manifest)
        if type(args.max_cases) is not int or args.max_cases!=len(manifest['cases']):
            raise IntegrationError('--max-cases must exactly equal manifest length')
        if not 0 < args.stage_timeout <= 30 or not 0 < args.observe_seconds <= 30:
            raise IntegrationError('Explicit timeouts must be within (0,30]s')
        checked=preflight_manifest(manifest,args.plan_dir)
        if args.evidence_mode == 'serial_file':
            from stage339_esp32_evidence import beginning
            if args.device_events_file is None:
                raise IntegrationError('--device-events-file required for serial_file mode')
            beginning(args.device_events_file)  # fail before BLE
        elif args.device_events_file is not None:
            raise IntegrationError('--device-events-file is only valid with serial_file mode')
        if args.unattended:
            if args.evidence_mode == 'manual':
                raise IntegrationError('Unattended cannot require a manual ESP32 event')
            from srcs.Send_Packet.passkey_run_policy import provider_from_environment
            if provider_from_environment() is None:
                raise IntegrationError('Unattended mode requires explicit fixed passkey fixture')
        elif args.live and os.environ.get('BSFUZZ_STAGE339_UNATTENDED') == '1':
            raise IntegrationError('Unattended fixture supplied without --unattended')
        if args.live:
            if not args.ack_live_campaign or (len(manifest['cases'])>1 and not args.ack_multiple_cases):
                raise IntegrationError('Live execution requires --ack-live-campaign and --ack-multiple-cases for batches')
            expected = {'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6',
                        'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
            for key,value in expected.items():
                if os.environ.get(key) != value:
                    raise IntegrationError(f'{key} must equal {value}')
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('GATE: STOP / NO BLE:',str(exc),flush=True)
        return 2
    print('STAGE 3.3.8 BSFUZZER INTEGRATED PASSKEY EXECUTION',flush=True)
    print(json.dumps({'manifest':str(path),'manifest_sha256':manifest_hash,
                      'case_count':len(checked),'cases':checked,
                      'policies':{'sources':'original_reviewed_seeds_only',
                          'ordering':'exact_manifest_order','no_hidden_generation':True,
                          'field_prerequisites':'Stage3.2_strict',
                          'state_prerequisites':'fresh_link_only_90_eligible',
                          'crypto_repair':False,'unknown_state':'stop_no_guess',
                          'continuation':'explicit_target_specific_only',
                          'manual_device_identity_event_between_cases':args.evidence_mode=='manual',
                          'stage339_evidence_mode':args.evidence_mode,
                          'coverage':'NOT_COMPUTED','spec_verdict':'NOT_EVALUATED',
                          'baseline_JustWorks':'UNMODIFIED',
                          'final_stochastic_experiment':'NOT_AUTHORIZED'}},
                     indent=2),flush=True)
    if args.plan:
        print('GATE: READY OFFLINE (NO BLUETOOTH / NO LLM / NO MUTATION SEND)',flush=True)
        return 0
    # Stage 3.3.8b: the REAL Fuzz_Session.fuzz() owns live case iteration.
    # Import lazily: offline --plan must never instantiate radio or LLM code.
    from BSFuzz.srcs.Test_Seq_Generation.SemFuzz import Fuzz_Session
    session = Fuzz_Session(
        sul=None, pairing_type='sc_passkey', config_file=None,
        passkey_campaign={'manifest':manifest,'manifest_path':path,
                          'manifest_sha':manifest_hash,'plan_dir':args.plan_dir,
                          'checked':checked,'stage_timeout':args.stage_timeout,
                          'observe_seconds':args.observe_seconds,
                          'evidence_mode':args.evidence_mode,
                          'device_events_file':args.device_events_file,
                          'unattended':args.unattended})
    return session.fuzz()


if __name__ == '__main__':
    sys.exit(main())
