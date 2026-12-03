#!/usr/bin/env python3
"""Read-only verification of a Stage339 unattended campaign: no BLE calls."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

def _hash(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def _require(ok,message):
    if not ok:raise ValueError(message)

def review(run_dir):
    run_dir=Path(run_dir).expanduser().resolve()
    summary=json.loads((run_dir/'summary.json').read_text())
    snapshot=json.loads((run_dir/'manifest_snapshot.json').read_text())
    events=[json.loads(x) for x in (run_dir/'events.jsonl').read_text().splitlines() if x.strip()]
    _require(snapshot.get('kind')=='stage338b_original_Fuzz_Session_fuzz_passkey_campaign','Incorrect campaign kind')
    _require(snapshot.get('dispatcher')=='Fuzz_Session.fuzz','Not original Fuzz_Session loop')
    _require(summary.get('fuzz_session_invoked') is True,'Fuzz_Session was not invoked')
    mode=snapshot.get('stage339_evidence_mode')
    _require(snapshot.get('stage339_unattended') is True and mode in ('host_only','serial_file'),
             'Not an unattended Stage339 run')
    _require(summary.get('stage339_evidence_mode')==mode,'Inconsistent evidence mode')
    _require(snapshot.get('manifest_sha256')==summary.get('manifest_sha256'),'Manifest hash mismatch')
    # Manifest source can be pruned later: snapshot is still present, but if the
    # original exists it must not have been changed in-place after the campaign.
    manifest=Path(snapshot['manifest_path'])
    if manifest.is_file():_require(_hash(manifest)==snapshot['manifest_sha256'],'Original manifest modified')
    cases=snapshot['manifest']['cases'];total=len(cases)
    _require(total>0 and summary.get('total_requested')==total,'Total manifest/case count mismatch')
    started=[x for x in events if x.get('status')=='started']
    pending=[x for x in events if x.get('status')=='host_pass_device_evidence_pending']
    finals=[x for x in events if x.get('status') in ('host_pass_identity_unverified','host_pass_esp32_identity_correlated')]
    stops=[x for x in events if x.get('status')=='STOP']
    n=summary.get('cases_started');p=summary.get('cases_host_pass');verified=summary.get('cases_device_identity_correlated')
    unknown=summary.get('cases_host_pass_identity_unverified');remaining=summary.get('not_started')
    _require(all(type(i)==int and 0<=i<=total for i in (n,p,verified,unknown,remaining)),'Invalid summary counters')
    _require(n+remaining==total and verified+unknown==p,'Contradictory summary counters')
    _require(len(started)==n and len(pending)==p and len(finals)<=p,'Missing/duplicated events')
    _require(len(stops)==int(bool(summary.get('stopped'))),'STOP event count disagrees with summary')
    _require([e['case_number'] for e in started]==list(range(1,n+1)),'Case ordering incorrect')
    _require(all(e['selected_case']==cases[e['case_number']-1] for e in started),'Selected mutation mismatches frozen manifest')
    _require(len(set(e['case_number'] for e in finals))==len(finals),'Multiple final statuses for one case')
    _require(sum(e['status']=='host_pass_esp32_identity_correlated' for e in finals)==verified,
             'Identity correlated count mismatch')
    for e in finals:
        _require(e.get('host_review',{}).get('host_mechanism')=='PASS','False host pass')
        result=Path(e.get('probe_result_path',''))
        _require(result.is_file() and result.name=='probe_result.json','Missing or unexpected probe_result.json')
        _require(e.get('probe_result_sha256')==_hash(result),'Probe result SHA256 changed or absent')
        data=json.loads(result.read_text())
        if e['status']=='host_pass_esp32_identity_correlated':
            _require(mode=='serial_file','Host-only run credited with device evidence')
            device=e.get('device_identity_evidence') or {}
            _require(device.get('device_log_verified_by')=='append_only_external_serial_file_operator_configured',
                     'Not verified by append-only serial-file mechanism')
            _require(device.get('device_observed_central_address')==data.get('central_address_for_esp32_correlation','').lower(),
                     'Device central mismatch')
        else:_require(e.get('device_identity_evidence') is None,'Unverified identity has unexpected device evidence')
    if not summary.get('stopped'):
        _require(n==p==total and len(finals)==p and remaining==0,'Incomplete campaign claimed success')
        gate='HOST_AND_DEVICE_IDENTITY_PASS' if verified==total else 'HOST_PASS_DEVICE_IDENTITY_PARTIAL_OR_UNKNOWN'
    else:
        _require(summary.get('stop_reason'),'STOP without reason')
        gate='STOPPED_WITH_RECORDED_FAILURE'
    return {'gate':gate,'campaign_dir':str(run_dir),'actual_loop':'Fuzz_Session.fuzz',
            'evidence_mode':mode,'requested':total,'started':n,'host_pass':p,
            'device_identity_correlated':verified,'identity_unverified':unknown,
            'not_started':remaining,'stopped':bool(summary.get('stopped')),
            'stop_reason':summary.get('stop_reason'),
            'spec_verdict':'NOT_EVALUATED','RF_delivery':'NOT_PROVEN',
            'final_comparative_coverage_valid':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir',required=True,type=Path)
    args=p.parse_args(argv)
    try:r=review(args.run_dir)
    except (ValueError,OSError,KeyError,TypeError) as e:
        print('GATE: STOP / UNATTENDED REVIEW:',e,file=sys.stderr);return 2
    print('STAGE339 UNATTENDED DEVELOPMENT REVIEW (READ-ONLY)')
    print(json.dumps(r,indent=2))
    return 2 if r['stopped'] else 0
if __name__=='__main__':sys.exit(main())
