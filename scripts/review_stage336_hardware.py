#!/usr/bin/env python3
"""Stage 3.3.6: fail-closed, read-only hardware probe verification gates.

NO BLE operations, no mutation execution, no changes to seeds or oracles.
--preflight invokes the existing Stage 3.3.5 --plan mode for ONE reviewed case.
--review checks the saved Stage 3.3.4/3.3.5 run against its frozen plan.
This checks host implementation evidence, NOT over-the-air delivery or compliance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from run_stage335_validation import CASES, STAGE333_TARGETS, case_by_name, args_for, review_original_indices


class VerificationError(ValueError):
    pass


def _need(condition, message):
    if not condition:
        raise VerificationError(message)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_hash(path: Path) -> str:
    return _sha(path.read_bytes())


def _read_dict(path: Path) -> dict:
    data = json.loads(path.read_text(encoding='utf-8'))
    _need(type(data) is dict, f'{path.name} must contain a JSON object')
    return data


def preflight_one(case, plan_dir, *, run=subprocess.run, catalog=None):
    """Only executes the reviewed Stage335 offline --plan, never --live."""
    if catalog is None:
        catalog = review_original_indices()
    _need(case.name in catalog, 'Selected case absent from verified original seed catalog')
    cmd = args_for(case, plan_dir=Path(plan_dir), stage_timeout=8,
                   observe_seconds=8, live=False)
    _need('--plan' in cmd and '--live' not in cmd, 'Offline mode not proven')
    result = run(cmd, cwd=str(ROOT), env=os.environ.copy(), text=True,
                 capture_output=True, check=False)
    _need(result.returncode == 0, 'Stage335 offline plan failed: ' + (result.stderr or result.stdout)[-1300:])
    output = result.stdout
    stage333 = case.target in STAGE333_TARGETS
    marker = ('STAGE 3.3.3 EXPLICIT ONE-MUTATION PLAN' if stage333 else
              'STAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN')
    pos = output.find(marker)
    _need(pos >= 0, 'Expected planning output marker not found')
    start = output.find('{', pos + len(marker))
    _need(start >= 0, 'No JSON plan in Stage335 output')
    try:
        plan, _ = json.JSONDecoder().raw_decode(output[start:])
    except json.JSONDecodeError as exc:
        raise VerificationError('Stage335 printed invalid planning JSON') from exc
    _need(type(plan) is dict, 'Plan is not a JSON object')
    seed = catalog[case.name]
    _need(plan.get('target') == case.target, 'Preflight switched target')
    _need(plan.get('round_1_based') == case.round, 'Preflight switched confirmation round')
    _need(plan.get('original_mutation') == seed['original_seed'], 'Preflight changed original seed')
    _need(plan.get('active_xml_precheck') == 'ready', 'XML mutation precheck is not ready')
    if stage333:
        xml = plan.get('xml_selection') or {}
        _need(xml.get('source') == 'explicit_development_override',
              'Stage3.3.3 XML must be an explicit reviewed override')
    else:
        xml = plan.get('xml') or {}
        _need(xml.get('selection') == 'explicit_development_override',
              'Live XML must be an explicit reviewed override')
    path = Path(str(xml.get('path', '')))
    _need(path.is_file() and _file_hash(path) == xml.get('sha256'), 'XML path/hash mismatch')
    policy = plan.get('policy') or {}
    if stage333:
        _need(policy.get('mutation') == 'exact_original_16_octets_in_one_smp_field',
              'Stage3.3.3 mutation policy changed')
        _need(policy.get('mutation_tx') == 'one_driver_send_attempt_no_application_retry',
              'Stage3.3.3 transmit policy changed')
        _need(policy.get('after_mutation') == 'observe_only_no_state_machine_updates_no_suffix',
              'Stage3.3.3 continuation policy changed')
        _need(policy.get('crypto') == 'no_authentication_recomputation_after_mutation',
              'Stage3.3.3 cryptographic policy changed')
        _need(policy.get('air_delivery') == 'not_proven_by_host_send',
              'Stage3.3.3 air-delivery policy changed')
        _need(policy.get('test_scope') == 'development_not_final_fuzzing_comparison',
              'Stage3.3.3 test-scope policy changed')
    else:
        _need(policy.get('case_count') == 1, 'Plan must authorize exactly one case')
        _need(policy.get('confirm_followup_random_enabled') is case.confirm_followup,
              'Unreviewed Confirm continuation flag')
        _need(policy.get('final_campaign') == 'not_enabled', 'Unexpected campaign authorization')
    return {'case':case.name, 'target':case.target, 'round':case.round,
            'xml_path':str(path), 'xml_sha256':xml['sha256'],
            'followup':case.confirm_followup,
            'seed_index_1_based':case.index, 'status':'READY_OFFLINE_ONLY'}


def verify_saved_run(case, run_dir: Path, *, esp32_address: str | None = None,
                     root: Path = ROOT, catalog: dict | None = None) -> dict:
    """Fail closed on host inconsistencies; independent device correlation is distinct.

    A host PASS establishes serialized mutation and driver-send evidence only.
    The ESP32 address is user-provided, never inferred from old console traffic.
    """
    if catalog is None:
        catalog = review_original_indices()
    run_dir = Path(run_dir)
    _need(run_dir.is_dir(), 'Run directory does not exist')
    plan = _read_dict(run_dir / 'plan.json')
    trace = _read_dict(run_dir / 'probe_result.json')
    original = catalog[case.name]['original_seed']
    stage333 = case.target in STAGE333_TARGETS
    expected_kind = ('stage33_3_single_original_seed_development_probe' if stage333 else
                     'stage334_explicit_one_original_smp_field_development_probe')
    _need(plan.get('kind') == expected_kind, 'Run plan has unrecognized kind for target')
    _need(plan.get('target') == case.target, 'Run target does not match expected case')
    _need(plan.get('round_1_based') == case.round, 'Incorrect round or unexpected round')
    _need(plan.get('original_mutation') == original, 'Run plan mutation is not original reviewed seed')
    _need(plan.get('schema_version') == 1, 'Unreviewed plan schema version')
    policy = plan.get('policy') or {}
    if stage333:
        _need(plan.get('original_seed_index_1_based') == case.index,
              'Stage3.3.3 original seed index differs from selected case')
        tokens = plan.get('unmutated_prerequisite_tokens')
        _need(isinstance(tokens, list) and bool(tokens) and
              plan.get('unmutated_prerequisite_count') == len(tokens),
              'Stage3.3.3 prerequisite token count invalid')
        _need(policy.get('prefix') == 'stage32_strict_unmutated_only',
              'Stage3.3.3 prerequisite policy changed')
        _need(policy.get('mutation') == 'exact_original_16_octets_in_one_smp_field',
              'Stage3.3.3 mutation policy changed')
        _need(policy.get('mutation_tx') == 'one_driver_send_attempt_no_application_retry',
              'Stage3.3.3 transmission policy changed')
        _need(policy.get('after_mutation') == 'observe_only_no_state_machine_updates_no_suffix',
              'Stage3.3.3 continuation policy changed')
        _need(policy.get('crypto') == 'no_authentication_recomputation_after_mutation',
              'Stage3.3.3 cryptographic policy changed')
        _need(policy.get('air_delivery') == 'not_proven_by_host_send',
              'Stage3.3.3 air delivery policy changed')
        _need(policy.get('test_scope') == 'development_not_final_fuzzing_comparison',
              'Stage3.3.3 test scope changed')
        _need(case.confirm_followup is False, 'Stage3.3.3 cannot perform Confirm followup')
        xml = plan.get('xml_selection') or {}
        _need(xml.get('source') == 'explicit_development_override',
              'Unreviewed or default XML selected for Stage3.3.3 live mutation')
    else:
        _need(policy.get('case_count') == 1, 'Plan not restricted to one case')
        _need(policy.get('confirm_followup_random_enabled') is case.confirm_followup,
              'Unexpected continuation policy')
        _need(policy.get('state_mutation_mapping') == 'still_not_approved_or_enabled',
              'State mutations unexpectedly authorized')
        _need(policy.get('final_campaign') == 'not_enabled', 'Campaign unexpectedly enabled')
        _need(policy.get('seed') == 'exact_original_bytes_no_padding_or_truncation',
              'Unexpected seed normalization policy')
        xml = plan.get('xml') or {}
        _need(xml.get('selection') == 'explicit_development_override',
              'Unreviewed or default XML selected for live mutation')
    selected_xml = Path(str(xml.get('path', '')))
    _need(selected_xml.is_file() and _file_hash(selected_xml) == xml.get('sha256'),
          'Selected XML no longer matches the run record')
    hashes = plan.get('sources_sha256') or {}
    _need(len(hashes) >= 10, 'Source hashes missing from original run')
    changed = []
    for rel, expected in hashes.items():
        file_path = root / rel
        if not file_path.is_file() or _file_hash(file_path) != expected:
            changed.append(rel)
    _need(not changed, 'Reviewed sources changed since run: ' + ', '.join(changed[:8]))

    _need(trace.get('error_reason') is None, 'Execution error recorded: ' + str(trace.get('error_reason')))
    _need(trace.get('mutation_transmission') == 'attempted', 'Mutation was not attempted')
    _need(trace.get('driver_send_returned') is True, 'Mutation driver send did not return')
    expected_rounds = (20 if case.target in ('dhkey_check', 'phase3_identity_irk')
                       else (case.round - 1 if case.round else 0))
    _need(trace.get('prefix_verified_rounds') == expected_rounds,
          f'Expected {expected_rounds} verified prerequisite rounds')
    _need(trace.get('spec_validation') == 'not_evaluated', 'Unexpected spec verdict')
    _need(trace.get('fault_classification') == 'not_assessed', 'Unexpected fault classification')
    _need(trace.get('air_delivery') == 'not_proven', 'Improper RF delivery claim')
    mutated_bytes = bytes.fromhex(original[3])
    expected_seed_hash = _sha(mutated_bytes)

    if case.target == 'phase3_identity_irk':
        _need(trace.get('status') == 'phase3_mutation_sent_host_only',
              'Phase3 probe did not reach its intentional injected stop')
        _need(trace.get('responder_dhkey_verified') is True and trace.get('encryption_verified') is True,
              'Phase3 encryption/authentication prerequisites not verified')
        _need(trace.get('reference_phase3_host_complete') is False,
              'Phase3 probe incorrectly claims reference completion')
        details = trace.get('mutation_evidence') or {}
        _need(details.get('payload_verified') is True, 'Phase3 mutated cleartext was not verified')
        _need(details.get('encrypted_frame_constructed') is True, 'Encrypted frame was not constructed')
        _need(details.get('reference_terminated_intentionally') is True,
              'Stage3.2 reference not intentionally stopped')
        _need(details.get('mutated_irk_sha256') == expected_seed_hash,
              'Phase3 IRK differs from original mutation seed')
        _need(details.get('cryptography_policy') ==
              'normal_LE_CCM_for_mutated_cleartext_payload_exactly_once',
              'Unexpected encrypted-payload preparation policy')
        _need(trace.get('continuation') == 'intentionally_stopped_before_remaining_initiator_keys',
              'Phase3 followup unexpectedly changed')
    else:
        _need(trace.get('status') == 'observation_recorded',
              'Early-stage probe did not finish recording observation')
        details = trace.get('packet_verification') or {}
        _need(details.get('mutation_field_sha256') == expected_seed_hash,
              'Serialized mutation field hash does not match seed')
        _need(details.get('smp_payload_exact_seed_verified') is True or
              details.get('mutated_field_only_within_smp_verified') is True,
              'No exact on-packet mutation verification flag')
        _need(type(trace.get('observation')) is dict,
              'Missing bounded observation record')
        if case.confirm_followup:
            followup = trace.get('confirm_followup_evidence') or {}
            _need(trace.get('continuation') == 'one_original_random_after_mutated_confirm',
                  'Reviewed Confirm continuation not completed')
            _need(followup.get('reference_random_transmission') == 'attempted' and
                  followup.get('reference_random_driver_send_returned') is True,
                  'Required original Random driver send not recorded')
            _need(followup.get('further_smp_suffix_sent') is False,
                  'Unexpected post-Random authentication suffix')
            _need(isinstance(followup.get('reference_random_sha256'), str) and
                  bool(re.fullmatch(r'[0-9a-f]{64}',followup['reference_random_sha256'])),
                  'Original Random evidence missing')
        else:
            _need(trace.get('continuation') == 'none_after_mutation',
                  'Unreviewed continuation following mutation')
    host_address = trace.get('central_address_for_esp32_correlation')
    _need(isinstance(host_address,str) and bool(re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}',host_address)),
          'Host central identity missing or malformed')
    if esp32_address is not None:
        _need(bool(re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}',esp32_address)),
              'ESP32 address must be six colon-delimited hex octets')
        _need(host_address.lower() == esp32_address.lower(),
              'ESP32 and host central identities DO NOT MATCH')
    return {
        'case': case.name,
        'host_mechanism': 'PASS',
        'mutation_driver_send_returned': True,
        'verified_prerequisite_rounds': expected_rounds,
        'device_observation': trace.get('device_observation','not_observed'),
        'host_central_address': host_address.lower(),
        'device_address_correlation': 'MATCH' if esp32_address else 'PENDING_EXTERNAL_ESP32_EVIDENCE',
        'on_air_delivery': 'NOT_PROVEN',
        'device_spec_verdict': 'NOT_EVALUATED',
        'fault_classification': 'NOT_ASSESSED',
        'note': ('Phase3 excludes Identity Address continuation and cannot identify device IRK rejection'
                 if case.target == 'phase3_identity_irk' else
                 'The single-case probe is a mechanism verification, not a Bluetooth specification verdict'),
        'run_dir': str(run_dir),
    }


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--cases',action='store_true',help='Offline list: no radio')
    mode.add_argument('--preflight',action='store_true',help='Offline one-case preflight: no radio')
    mode.add_argument('--review',action='store_true',help='Read-only review of one saved hardware run')
    p.add_argument('--case',choices=[c.name for c in CASES])
    p.add_argument('--plan-dir',type=Path)
    p.add_argument('--run-dir',type=Path)
    p.add_argument('--esp32-address',type=str,
                   help='Explicit central address from the SAME ESP32 connection (manual evidence)')
    args=p.parse_args(argv)
    if args.cases:
        for case in CASES:
            print(f'{case.name:31} target={case.target:22} round={str(case.round):4} '
                  f'original_seed={case.index:3} followup={case.confirm_followup}')
        print('NO BLE traffic. No test batch. One reviewed case per hardware invocation.')
        return 0
    if not args.case:
        p.error('Select --case explicitly')
    case=case_by_name(args.case)
    print('STAGE 3.3.6 HARDWARE VERIFICATION GATE', flush=True)
    print('CASE:',case.name, 'TARGET:',case.target, 'SEED_INDEX:',case.index,
          'ROUND:',case.round,flush=True)
    try:
        if args.preflight:
            _need(args.plan_dir is not None and args.run_dir is None and args.esp32_address is None,
                  'Offline preflight requires --plan-dir only')
            report=preflight_one(case,args.plan_dir)
        else:
            _need(args.run_dir is not None and args.plan_dir is None,
                  'Review requires --run-dir and no --plan-dir')
            report=verify_saved_run(case,args.run_dir,esp32_address=args.esp32_address)
    except (VerificationError, ValueError, OSError, KeyError, TypeError,
            json.JSONDecodeError) as exc:
        print('GATE: STOP', flush=True)
        print('REASON:',str(exc),flush=True)
        print('No additional hardware cases should be run until investigated.',flush=True)
        return 2
    print(json.dumps(report,indent=2,sort_keys=True),flush=True)
    if args.review and not args.esp32_address:
        print('GATE: HOST PASS, DEVICE CORRELATION PENDING',flush=True)
        print('Enter ESP32 central address from THIS connection; otherwise stop before next case.',flush=True)
        return 3
    print('GATE: READY (offline)' if args.preflight else
          'GATE: HOST PASS + ADDRESS CORRELATED; DEVICE BEHAVIOR STILL REQUIRES INTERPRETATION',
          flush=True)
    print('No BLE communication or modifications performed by this reviewer.',flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
