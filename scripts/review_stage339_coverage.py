#!/usr/bin/env python3
"""Read-only conservative coverage of VERIFIED BSFuzzer pairing observations.

Stage 3.3.9 measurement uses one frozen union denominator for Just Works and
Passkey Entry. This parser only maps reviewed host traces and correlated
ESP32/peer events; it does not infer on-air delivery or count driver.send as
an observed transition. No full experimental comparison is claimed here.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from srcs.Test_Seq_Generation.pairing_coverage_model import (
    CoverageTracker, CoverageEvidenceError, merge_reports, MODEL_ID,
)


def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def checked_host_trace(tracker, record, *, evidence_path, host_mechanism):
    """Explicit support limited to reviewed SC Passkey probe results.

    Host progress records must originate from strict peer-response checks, but
    they are still *host observations* and not independent RF measurements.
    """
    if tracker.mode!='sc_passkey' or host_mechanism!='PASS':
        return
    n=record.get('prefix_verified_rounds',record.get('rounds_verified',0))
    if type(n) is not int or not 0<=n<=20:return
    # Avoid inventing negotiated checkpoints from sends that never received a
    # corresponding peer response: at least one confirmed round required.
    if n<=0:return
    def state(s):tracker.credit(s,source='strict_host_rx',artifact=evidence_path,observed=True)
    def edge(a,b):tracker.edge(a,b,source='strict_host_rx',artifact=evidence_path,observed=True)
    for s in ('connected','pairing_negotiated','peer_public_key',
              'passkey_confirm_exchange','passkey_round_verified'):
        state(s)
    for e in (('connected','pairing_negotiated'),('pairing_negotiated','peer_public_key'),
              ('peer_public_key','passkey_confirm_exchange'),
              ('passkey_confirm_exchange','passkey_round_verified')):
        edge(*e)
    tracker.strict_rounds(n,artifact=evidence_path,reviewed=True)
    if n>=2:edge('passkey_round_verified','passkey_confirm_exchange')
    if n==20:
        state('passkey_20_verified');edge('passkey_round_verified','passkey_20_verified')
    # Later stages require their OWN strict checks, not just 20 rounds.
    if record.get('responder_dhkey_verified') is True and n==20:
        state('responder_dhkey_verified');edge('passkey_20_verified','responder_dhkey_verified')
    if record.get('encryption_verified') is True and 'responder_dhkey_verified' in tracker.states:
        state('link_encrypted');edge('responder_dhkey_verified','link_encrypted')
    if record.get('phase3_host_observed') is True and 'link_encrypted' in tracker.states:
        state('phase3_key_distribution');edge('link_encrypted','phase3_key_distribution')
        state('host_complete');edge('phase3_key_distribution','host_complete')
    # Never award device_auth_success from host completion or an ambiguous
    # ESP-IDF Authentication complete callback (can indicate FAILED).
    if record.get('device_observation')=='peer_pairing_failed_observed':
        state('pairing_failed')
        origin=('passkey_20_verified' if n==20 else 'passkey_round_verified')
        edge(origin,'pairing_failed')


def review_campaign(directory):
    directory=Path(directory).expanduser().resolve()
    summary=json.loads((directory/'summary.json').read_text())
    snapshot=json.loads((directory/'manifest_snapshot.json').read_text())
    if summary.get('kind')!='stage338b_original_Fuzz_Session_fuzz_passkey_campaign':
        raise ValueError('Unrecognized campaign kind; cannot assign pairing states')
    if snapshot.get('dispatcher')!='Fuzz_Session.fuzz':
        raise ValueError('Campaign did not use reviewed fuzz loop')
    if summary.get('manifest_sha256')!=snapshot.get('manifest_sha256'):
        raise ValueError('Manifest evidence hashes disagree')
    events=[json.loads(x) for x in (directory/'events.jsonl').read_text().splitlines() if x.strip()]
    last={}
    for event in events:
        idx=event['case_number']
        if type(idx) is not int or idx<1 or idx>summary['total_requested']:
            raise ValueError('Malformed case number')
        last[idx]=event
    tracker=CoverageTracker('sc_passkey')
    totals={'host_reviewed_cases':0,'device_identity_events':0,'host_only_unverified_identity_cases':0,
            'stopped_cases':0}
    for idx,ev in sorted(last.items()):
        state=ev.get('status')
        if state=='STOP':totals['stopped_cases']+=1;continue
        if state not in ('host_pass_esp32_identity_correlated','host_pass_identity_unverified'):
            continue
        host=ev.get('host_review')
        if not isinstance(host,dict) or host.get('host_mechanism')!='PASS':
            raise ValueError('Case claims host pass without verified host result')
        result=Path(ev['probe_result_path']).resolve()
        if result.name!='probe_result.json' or not result.is_file():
            raise ValueError('Probe result file unavailable or unexpected')
        if Path.home().resolve() not in result.parents and directory.parent not in result.parents:
            raise ValueError('Probe result outside home or campaign evidence tree')
        recorded_sha=ev.get('probe_result_sha256')
        if summary.get('stage339_evidence_mode') is not None and (
                not recorded_sha or recorded_sha!=sha(result)):
            raise ValueError('Stage339 host evidence changed or lacks frozen probe SHA256')
        record=json.loads(result.read_text())
        totals['host_reviewed_cases']+=1
        checked_host_trace(tracker,record,evidence_path=str(result)+'#sha256='+sha(result),
                           host_mechanism=host['host_mechanism'])
        if state=='host_pass_esp32_identity_correlated':
            evidence=ev.get('device_identity_evidence')
            if not isinstance(evidence,dict) or evidence.get('device_observed_central_address') != \
                    record.get('central_address_for_esp32_correlation','').lower():
                raise ValueError('Device evidence does not match actual host identity')
            totals['device_identity_events']+=1
        else:totals['host_only_unverified_identity_cases']+=1
    report=tracker.report()
    report['campaign_dir']=str(directory)
    report['verification_scope']='development_host_strict_RX_and_separately_correlated_identity'
    report['counts']=totals
    report['final_contract_coverage_valid']=False
    report['reason_final_not_valid']='JustWorks parity and independent device event collection not established'
    return report


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir',required=True,type=Path)
    a=p.parse_args(argv)
    try:report=review_campaign(a.run_dir)
    except (OSError,ValueError,TypeError,KeyError,CoverageEvidenceError) as exc:
        print('GATE: STOP / COVERAGE REVIEW:',exc,file=sys.stderr);return 2
    print('STAGE339 COVERAGE REVIEW (READ ONLY, DEVELOPMENT EVIDENCE)')
    print(json.dumps(report,indent=2))
    print('NO FINAL JUST WORKS COMPARISON / NO RF PROOF / NO SPECIFICATION VERDICT')
    return 0

if __name__=='__main__':sys.exit(main())
