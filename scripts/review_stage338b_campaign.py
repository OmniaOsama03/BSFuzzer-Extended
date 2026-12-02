#!/usr/bin/env python3
"""READ-ONLY Stage 3.3.8b Fuzz_Session campaign evidence/accounting reviewer.

Checks saved manifest hash, enumerated cases, events and summary consistency.
It does NOT prove RF delivery, authenticated-state coverage, BLE compliance,
or the origin/authenticity of a pasted ESP32 monitor event.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys


def need(test, message):
    if not test:
        raise ValueError(message)


def evaluate(folder: Path):
    folder=Path(folder).expanduser().resolve()
    snapshot=json.loads((folder/'manifest_snapshot.json').read_text())
    summary=json.loads((folder/'summary.json').read_text())
    events=[json.loads(line) for line in (folder/'events.jsonl').read_text().splitlines() if line.strip()]
    need(snapshot.get('kind')=='stage338b_original_Fuzz_Session_fuzz_passkey_campaign',
         'Unknown campaign kind')
    need(snapshot.get('dispatcher')=='Fuzz_Session.fuzz', 'Does not identify the actual Fuzz_Session loop')
    need(summary.get('fuzz_session_invoked') is True,'Missing Fuzz_Session evidence')
    manifest=snapshot.get('manifest') or {}
    cases=manifest.get('cases')
    need(isinstance(cases,list) and cases,'Empty or missing manifest cases')
    original=Path(snapshot['manifest_path'])
    # If original file still exists, confirm it has not drifted; the embedded
    # snapshot is authoritative for historic review if original is unavailable.
    if original.is_file():
        digest=hashlib.sha256(original.read_bytes()).hexdigest()
        need(digest == snapshot['manifest_sha256'], 'Manifest source changed since run')
    need(summary['manifest_sha256']==snapshot['manifest_sha256'],'Summary manifest digest differs')
    n=len(cases)
    started=summary['cases_started']; host=summary['cases_host_pass']
    linked=summary['cases_device_identity_correlated']; not_started=summary['not_started']
    need(n==summary['total_requested'],'Total requested differs from original selected manifest')
    need(all(type(v)==int and 0 <= v <= n for v in (started,host,linked,not_started)),
         'Negative/non-integer/out-of-bounds case accounting')
    need(started+not_started==n and linked<=host<=started,'Campaign counters inconsistent')
    need(summary.get('coverage')=='NOT_COMPUTED' and summary.get('spec_verdict')=='NOT_EVALUATED'
         and summary.get('air_delivery')=='NOT_PROVEN','Unsupported coverage/spec/RF claim')
    starts=[e for e in events if e.get('status')=='started']
    successes=[e for e in events if e.get('status')=='host_pass_esp32_identity_correlated']
    partials=[e for e in events if e.get('status')=='host_pass_device_evidence_pending']
    stops=[e for e in events if e.get('status')=='STOP']
    need(len(starts)==started and [e.get('case_number') for e in starts]==list(range(1,started+1)),
         'Start events incomplete or incorrectly ordered')
    need(len(successes)==linked and len(partials)==host,'Completed or host-pass event count mismatch')
    need(all(e.get('selected_case')==cases[e['case_number']-1] for e in starts),
         'Executed case differs from source manifest order')
    need(len(stops)==int(summary['stopped']), 'Stop events and summary disagree')
    need(all(e.get('case_number') in {start['case_number'] for start in starts} for e in stops),
         'STOP event does not follow a started case')
    if not summary['stopped']:
        need(started==n and host==n and linked==n,'Incomplete campaign claims success')
    else:
        need(summary.get('stop_reason') and not_started==n-started,'Missing fail-closed stop details')
    for e in successes:
        evidence=e.get('device_identity_evidence') or {}
        review=e.get('review') or {}
        need(evidence.get('event_kind') in ('application_connected','application_auth_event',
             'application_disconnected','controller_cleanup_only'),'Unrecognized device event classification')
        need(evidence.get('device_log_verified_by')=='operator_pasted_line_not_independent_file_capture',
             'Device evidence was not identified as operator supplied')
        need(review.get('host_mechanism')=='PASS' and review.get('device_address_correlation')=='MATCH',
             'Identity event was counted without host/device gate')
    outcomes=[]
    for i,case in enumerate(cases,1):
        event=next((e for e in successes if e['case_number']==i),None)
        stop=next((e for e in stops if e['case_number']==i),None)
        kind=(case['target'] if case['kind']=='field' else f"original_state_seed_{case['state_seed_index_1_based']}")
        status=('HOST_PASS_WITH_DEVICE_IDENTITY_ONLY' if event else
                'STOPPED' if stop else 'NOT_STARTED')
        event_kind=(event.get('device_identity_evidence') or {}).get('event_kind') if event else None
        outcomes.append({'index':i,'kind':kind,'result':status,'ESP32_event_kind':event_kind})
    return {'gate':'ACCOUNTING_VALID_COMPLETE_HOST_AND_MANUAL_ESP32_IDENTITY' if not summary['stopped']
            else 'ACCOUNTING_VALID_STOPPED_CAMPAIGN','actual_fuzz_loop':'Fuzz_Session.fuzz',
            'requested':n,'started':started,'host_pass':host,'device_identity_correlated':linked,
            'not_started':not_started,'stopped':summary['stopped'],'stop_reason':summary['stop_reason'],
            'cases':outcomes,'coverage':'NOT_COMPUTED','BLE_spec_verdict':'NOT_EVALUATED',
            'radio_delivery':'NOT_PROVEN',
            'device_evidence_limit':'operator_pasted_line_only_not_authenticated_machine_capture'}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-dir',type=Path,required=True,help='Exact CAMPAIGN_DIR printed by the run')
    args=ap.parse_args()
    try:
        print('STAGE 3.3.8b FUZZ_SESSION REVIEW (READ ONLY)')
        print(json.dumps(evaluate(args.run_dir),indent=2))
        return 0
    except (ValueError,KeyError,OSError,TypeError,json.JSONDecodeError) as exc:
        print('GATE: STOP / EVIDENCE INCONSISTENT:',str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':sys.exit(main())
