#!/usr/bin/env python3
"""Read-only verifier for exact early-state sequence replay from Stage 3.3.7.

Proof is limited to original token sequence and host driver sends. An external
ESP32 log is still needed for address correlation; no BLE compliance, on-air
receipt, or authenticated Passkey state coverage is inferred from this gate.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from run_stage337_state import (select_state, CONTINUE_RECORD_PARTIAL,
                                peer_terminated_partial_path)

class StateReviewError(ValueError):pass

def _need(ok,reason):
    if not ok:raise StateReviewError(reason)


def review(run_dir, *, esp32_address=None):
    run_dir=Path(run_dir).expanduser().resolve()
    plan=json.loads((run_dir/'plan.json').read_text())
    trace=json.loads((run_dir/'probe_result.json').read_text())
    _need(plan.get('kind')=='stage337_exact_original_early_state_development_probe',
          'wrong_saved_state_run_kind')
    _need(plan.get('schema_version')==1,'unknown_state_run_schema')
    source=select_state(plan_dir=plan['source_plan_dir'],
                        state_index=plan['state_seed_index_1_based'])
    for key in ('original_seed_unmodified','original_tokens','source_seed_sha256',
                'source_plan_summary_sha256','source_code_sha256'):
        _need(plan.get(key)==source.get(key),'state_plan_disagrees_with_original: '+key)
    for rel,sha in source['source_code_sha256'].items():
        candidate=(ROOT/rel).resolve()
        _need(ROOT.resolve() in candidate.parents and candidate.is_file(),
              'original_reviewed_source_missing')
        _need(hashlib.sha256(candidate.read_bytes()).hexdigest()==sha,
              'reviewed_source_changed_since_run: '+rel)
    tokens=source['original_tokens']
    policy=(plan.get('policy') or {}).get('state_probe_policy')
    partial=(policy==CONTINUE_RECORD_PARTIAL and
             trace.get('state_probe_policy')==CONTINUE_RECORD_PARTIAL and
             trace.get('stop_on_inconclusive_state') is False and
             peer_terminated_partial_path(trace,tokens))
    if partial:
        completion='peer_terminated_before_suffix'
        sent=trace['sent_step_count']
    else:
        _need(trace.get('status')=='all_original_tokens_sent_host_only',
              'state_path_was_not_fully_executed_on_host')
        _need(trace.get('sent_step_count')==len(tokens) and trace.get('unsent_suffix')==[],
              'incomplete_state_path')
        completion='all_original_tokens_sent'
        sent=len(tokens)
    _need(trace.get('original_tokens')==tokens,'state_trace_changed_tokens')
    steps=trace.get('steps')
    _need(isinstance(steps,list) and len(steps)==sent,'incorrect_state_step_count')
    for i,(step,token) in enumerate(zip(steps,tokens[:sent])):
        _need(step.get('token_index')==i and step.get('original_token')==token,
              'original_state_sequence_reordered')
        _need(step.get('driver_send_attempted') is True and
              step.get('driver_send_returned') is True,
              'state_step_driver_send_missing')
        _need(bool(re.fullmatch('[0-9a-f]{64}',str(step.get('serialized_sha256','')))),
              'state_step_serialization_hash_missing')
        _need(type(step.get('observation')) is dict,'state_step_observation_missing')
    _need(trace.get('air_delivery')=='not_proven','unearned_RF_delivery_claim')
    _need(trace.get('spec_validation')=='not_evaluated','unearned_spec_verdict')
    _need(trace.get('no_canonical_prefix_or_suffix_inserted') is True,
          'unreviewed_state_prefix_or_suffix')
    _need(trace.get('no_authentication_claim') is True,'unearned_passkey_auth_claim')
    addr=trace.get('central_address_for_esp32_correlation')
    pat=r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}'
    _need(isinstance(addr,str) and re.fullmatch(pat,addr),'invalid_host_central_address')
    if esp32_address is None:
        correlation='PENDING_EXTERNAL_ESP32_LOG'
    else:
        _need(bool(re.fullmatch(pat,esp32_address)),'malformed_external_device_address')
        _need(addr.lower()==esp32_address.lower(),'ESP32_host_address_mismatch')
        correlation='MATCH'
    return {'case':'original_state_seed_'+str(plan['state_seed_index_1_based']),
            'host_mechanism':'PASS',
            'original_state_tokens_sent':sent,
            'original_state_tokens_total':len(tokens),
            'state_path_completion':completion,
            'state_probe_policy':policy or 'stop_on_inconclusive',
            'device_address_correlation':correlation,
            'host_central_address':addr,
            'original_passkey_authenticated_state_covered':'NOT_ESTABLISHED',
            'air_delivery':'NOT_PROVEN',
            'device_spec_verdict':'NOT_EVALUATED',
            'run_dir':str(run_dir)}


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-dir',type=Path,required=True)
    ap.add_argument('--esp32-address')
    args=ap.parse_args(argv)
    try:result=review(args.run_dir,esp32_address=args.esp32_address)
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print('GATE: STOP: '+str(exc))
        return 2
    print(json.dumps(result,indent=2))
    print('GATE: HOST PASS'+(' + ADDRESS CORRELATED' if args.esp32_address else '; ADDRESS PENDING'))
    return 0 if args.esp32_address else 3

if __name__=='__main__':sys.exit(main())
