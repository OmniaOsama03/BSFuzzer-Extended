#!/usr/bin/env python3
"""Stage 3.3.4 opt-in ONE-mutation development probe; NOT full fuzz campaign.

--plan never connects; --live sends at most one selected mutated SMP payload
on a fresh Passkey Entry connection. Early SMP targets stop after mutation.
Encrypted IRK payload test uses Stage 3.2's reference procedure only until
negotiated encrypted key distribution, then stops before the subsequent keys.
No state seed is auto-mapped, no spec finding is automatically emitted.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import platform
import sys
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / 'scripts', ROOT / 'libs', ROOT / 'libs' / 'boofuzz'):
    sys.path.insert(0, str(path))

import plan_stage33_mutations as planner
import review_stage33_execution as reviewer
from BSFuzz.srcs.Send_Packet.passkey_extended_probe import (
    FIELD_TARGETS, select_early_point, validate_exact_seed, execute_early,
)
from BSFuzz.srcs.Send_Packet.passkey_phase3_probe import (
    PHASE3_TARGET, validate_irk_seed, Phase3IRKMutationSession,
)
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import MutationProbeError
from BSFuzz.srcs.Send_Packet.passkey_confirm_followup import continue_confirm_with_reference_random
from BSFuzz.srcs.Test_Seq_Generation.xml_metadata_selection import select_xml_metadata

PHASE3_NAME = 'phase3_identity_irk'
ALL_TARGETS = tuple(FIELD_TARGETS) + (PHASE3_NAME,)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def select_original(*, plan_dir, target, round_number, seed_index):
    reviewed = reviewer.inspect(plan_dir)  # reverify hashes and contents, no BLE
    cfg = json.loads(planner.CONFIG.read_text())
    seed_file = planner.resolve_config_path(
        cfg['semfuzz']['field_seed_file_path'], cfg['llm']['model_provider'])
    all_seeds = json.loads(seed_file.read_text())
    point = None
    if target == PHASE3_NAME:
        packet, layer, field = PHASE3_TARGET
        if round_number is not None:
            raise ValueError('Phase 3 identity IRK has no round number')
        inventory = reviewed['summary']['unscheduled_packet_inventory']
        matches = [i for i in inventory if i['packet'] == packet
                   and i['category'] == 'later_smp_possible_phase3'
                   and not i['execution_authorized']]
        if len(matches) != 1 or matches[0]['seed_entries'] != len(all_seeds[packet]):
            raise ValueError('Phase 3 inventory is missing or inconsistent')
        # The original planning report does NOT authorize Phase 3 execution.
        # This separate explicit one-off development probe is not a campaign.
        evidence = {'selection': 'unscheduled_phase3_original_inventory',
                    'original_inventory_execution_authorized': False}
    else:
        info = FIELD_TARGETS[target]
        packet, layer, field = info.packet, info.layer, info.field
        point = select_early_point(target, round_number)
        matches = [r for r in reviewed['field_rows']
                   if r['step_index_0_based'] == point.token_index
                   and r['selected_packet_key'] == packet
                   and r['seed_index_1_based'] == seed_index]
        if len(matches) != 1:
            raise ValueError('Mutation/position not found uniquely in verified planner')
        evidence = {'selection': 'original_canonical_field_position',
                    'planner_candidate_index': matches[0]['candidate_index_in_current_field_loop'],
                    'planner_xml_precheck': matches[0]['xml_precheck'],
                    'planner_execution_authorized': matches[0]['execution_authorized']}
        if evidence['planner_execution_authorized']:
            raise ValueError('Unexpected planning authorization; inspect changed plan')
    if type(seed_index) is not int or not 1 <= seed_index <= len(all_seeds[packet]):
        raise ValueError('1-based seed index outside original dataset')
    original = all_seeds[packet][seed_index - 1]
    if original[:3] != [packet, layer, field]:
        raise ValueError('Selected index does not target the requested SMP payload field')
    if point is not None and matches[0]['mutation_unmodified'] != original:
        raise ValueError('Original mutation changed since verified planner')
    return point, original, evidence, seed_file, reviewed


def active_xml_field(*, target):
    cfg = json.loads(planner.CONFIG.read_text())
    cfg_xml = planner.resolve_config_path(
        cfg['semfuzz']['xml_file_path'], cfg['llm']['model_provider'])
    selected = select_xml_metadata(str(cfg_xml))
    if target == PHASE3_NAME:
        _, layer, field = PHASE3_TARGET
    else:
        t = FIELD_TARGETS[target]
        layer, field = t.layer, t.field
    root = ET.parse(selected.path).getroot()
    packets = root.findall(f".//packet[@name='{layer}']")
    if not packets:
        return 'Packet not found: ' + layer, selected
    for packet in packets:
        for item in packet.findall('.//field'):
            if item.get('name') == field:
                bit = item.find('field_bit_length')
                if bit is not None and bit.text:
                    return bit.text, selected
    return f'Field {field} not found in packet {layer}', selected


def plan_data(*, target, point, original, evidence, seed_file, reviewed, selected_xml,
              stage_timeout, observe_seconds):
    paths = [seed_file, planner.CONFIG, planner.FUZZER, planner.FULL_PAIRING,
             planner.PREFIX, planner.DEVICE,
             ROOT/'srcs/Send_Packet/passkey_extended_probe.py',
             ROOT/'srcs/Send_Packet/passkey_phase3_probe.py',
             ROOT/'srcs/Send_Packet/passkey_phase3_followup.py',
             ROOT/'srcs/Send_Packet/passkey_mutation_probe.py',
             ROOT/'srcs/Send_Packet/passkey_confirm_followup.py',
             ROOT/'scripts/run_stage335_validation.py',
             ROOT/'srcs/Send_Packet/Bluetooth_SUL.py',
             ROOT/'srcs/Send_Packet/Packet_Constuction.py',
             ROOT/'srcs/Send_Packet/BLE_SMP.py',
             ROOT/'scripts/run_stage334_probe.py']
    return {
        'schema_version': 1,
        'kind': 'stage334_explicit_one_original_smp_field_development_probe',
        'target': target, 'round_1_based': point.round_index if point else None,
        'canonical_step_index_0_based': point.token_index if point else None,
        'unmutated_prerequisite_tokens': list(point.prefix) if point else
            'Stage32_verified_to_encrypted_negotiated_initiator_phase3',
        'original_mutation': original,
        'seed_evidence': evidence,
        'plan_dir': str(reviewed['plan_dir']),
        'original_seed_file': str(seed_file),
        'xml': {'path': selected_xml.path, 'sha256': selected_xml.sha256,
                'selection': selected_xml.source},
        'sources_sha256': {str(p.relative_to(ROOT)): sha(p) for p in paths},
        'timeouts': {'smp_stage': stage_timeout, 'after_mutation': observe_seconds},
        'policy': {
            'case_count': 1,
            'prefix': 'Stage32_strict_response_required',
            'seed': 'exact_original_bytes_no_padding_or_truncation',
            'on_wrong_state': 'no_mutation_send',
            'post_mutation': 'no_suffix_no_recovery_no_retransmit',
            'encrypted_phase3': ('LE_CCM_once_to_encode_mutated_cleartext_IRK'
                                 if target == PHASE3_NAME else 'not_applicable'),
            'phase3_limit': ('Identity_Address_not_sent_after_IRK_mutation;'
                             'ESP32 timeout_cannot_be_attributed_to_IRK_alone'
                             if target == PHASE3_NAME else 'not_applicable'),
            'state_mutation_mapping': 'still_not_approved_or_enabled',
            'mutation_execution': 'application_driver_send_not_air_delivery_proof',
            'device_verdict': 'requires_separate_SMP_spec_and_device_evidence',
            'final_campaign': 'not_enabled',
        },
    }


def passive_encrypted_observation(sul, seconds):
    """Passive raw receive only; cannot claim encrypted SMP parse or fault."""
    from scapy.layers.bluetooth4LE import BTLE
    deadline = time.monotonic() + seconds
    frames = matched = parse_error = 0
    while time.monotonic() < deadline:
        data = sul.driver.raw_receive()
        if not data:
            continue
        frames += 1
        try:
            pkt = BTLE(data)
            if getattr(pkt, 'access_addr', None) == sul.packet_construction.access_address:
                matched += 1
        except Exception:
            parse_error += 1
    return {'outcome': 'encrypted_raw_frames_only_no_smp_verdict',
            'raw_received': frames, 'matching_access_address': matched,
            'decode_error': parse_error,
            'decrypted_smp_verified': False, 'spec_validation': 'not_evaluated',
            'air_delivery': 'not_proven'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--live', action='store_true')
    parser.add_argument('--plan-dir', type=Path, required=True)
    parser.add_argument('--target', choices=ALL_TARGETS, required=True)
    parser.add_argument('--round', dest='round_number', type=int)
    parser.add_argument('--seed-index', type=int, required=True)
    parser.add_argument('--stage-timeout', type=float, default=8)
    parser.add_argument('--observe-seconds', type=float, default=8)
    parser.add_argument('--phase3-followup-address', action='store_true',
                        help='Opt-in: after mutated IRK, send ONE original encrypted Identity Address then stop')
    parser.add_argument('--confirm-followup-random', action='store_true',
                        help='Opt-in: after mutated Confirm and fresh peer Confirm, send ONE original Random then observe')
    args = parser.parse_args(argv)
    if args.phase3_followup_address and args.target != PHASE3_NAME:
        parser.error('--phase3-followup-address requires phase3_identity_irk target')
    if args.confirm_followup_random and args.target != 'confirm':
        parser.error('--confirm-followup-random is valid ONLY for target confirm')
    if args.stage_timeout <= 0 or args.observe_seconds <= 0:
        parser.error('timeouts must be positive')
    try:
        point, seed, evidence, seed_file, reviewed = select_original(
            plan_dir=args.plan_dir, target=args.target,
            round_number=args.round_number, seed_index=args.seed_index)
        width, selected_xml = active_xml_field(target=args.target)
        try:
            data = (validate_irk_seed(seed, width) if args.target == PHASE3_NAME else
                    validate_exact_seed(seed, target=args.target, xml_width=width))
            precheck = 'ready'
        except MutationProbeError as exc:
            data, precheck = None, 'blocked:' + exc.reason
        plan = plan_data(target=args.target, point=point, original=seed,
            evidence=evidence, seed_file=seed_file, reviewed=reviewed,
            selected_xml=selected_xml, stage_timeout=args.stage_timeout,
            observe_seconds=args.observe_seconds)
    except (ValueError, KeyError, FileNotFoundError, RuntimeError, ET.ParseError) as exc:
        parser.error(str(exc))
    plan['active_xml_precheck'] = precheck
    if args.phase3_followup_address:
        plan['policy']['phase3_followup_address_enabled'] = True
        plan['policy']['post_mutation'] = ('after exactly one mutated IRK, send one original '
                                           'encrypted Identity Address; stop; no retries or IRK repair')
        plan['policy']['phase3_limit'] = ('one original encrypted Identity Address sent after mutated IRK; '
                                           'no further Phase3; device acceptance not proven')
    else:
        plan['policy']['phase3_followup_address_enabled'] = False
    if args.confirm_followup_random:
        plan['policy']['post_mutation'] = (
            'await actual responder Confirm; then send original unmutated '
            'round Random once; observe; STOP; no cryptographic repair')
        plan['policy']['confirm_followup_random_enabled'] = True
    else:
        plan['policy']['confirm_followup_random_enabled'] = False
    print('STAGE 3.3.4 EXPLICIT ONE-MUTATION PLAN')
    print(json.dumps({k: plan[k] for k in ('target', 'round_1_based', 'original_mutation',
        'seed_evidence', 'active_xml_precheck', 'xml', 'policy')}, indent=2), flush=True)
    if args.plan:
        print('PLAN ONLY: no Bluetooth, no device discovery, no files written.')
        return 0
    if data is None:
        parser.error('Selected mutation blocked by exact-size/XML preflight; no BLE attempted.')
    if selected_xml.source != 'explicit_development_override':
        parser.error('Live requires explicit hash-checked Stage 2 XML; default forbidden')
    needed = {'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6',
              'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
    for k,v in needed.items():
        if os.environ.get(k) != v:
            parser.error(f'Require {k}={v} before --live')
    # Stage339: explicit fixed-passkey *development* fixture; no default override.
    from BSFuzz.srcs.Send_Packet.passkey_run_policy import provider_from_environment
    stage339_provider = provider_from_environment()
    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Log_Config.logger_config import configure_logger
    from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target
    from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
    from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
    dev = config.device
    if (dev['pairing_type'] != 'sc_passkey' or dev['packet_layer'] != 6
            or int(dev['role']) != 1 or int(dev['iat']) != 1
            or not {1,3} <= set(dev['return_handle_layer'])):
        parser.error('Runtime requires Passkey Entry, static random central, LL and SMP RX')
    if not os.path.exists(dev['port_name']):
        parser.error(f'Missing dongle serial port: {dev["port_name"]}')
    os.umask(0o077)
    output = Path.home()/'bsfuzzer_verification'/(
        'stage334_one_mutation_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    plan['created_utc'] = datetime.now(timezone.utc).isoformat()
    plan['environment'] = {'python':sys.version, 'platform':platform.platform(),
                           'device':dev['target_name'], 'port':dev['port_name']}
    (output/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
    configure_logger(Path(dev['config_file']).stem,
                     str(output/'runtime_PRIVATE.log'), logging.WARNING)
    print('RUN_DIR='+str(output),flush=True)
    sul = driver = None
    trace = {'status':'not_started', 'mutation_transmission':'not_attempted'}
    started = time.monotonic()
    try:
        driver = NRF52Dongle(port_name=dev['port_name'], logs_pcap=dev['logs_pcap'],
                             pcap_filename=str(output/'radio_PRIVATE.pcap'))
        iat,rat = int(dev['iat']), int(dev['rat'])
        def refresh(previous_address, previous_rat):
            return discover_target(driver, target_name=dev['target_name'],
                previous_address=previous_address, previous_rat=previous_rat,
                iat=iat, service_uuid=dev['target_service_uuid16'],
                timeout=dev['discovery_timeout'])
        address,rat = refresh(dev['advertiser_address'], rat)
        layers={0:'adv_pkts',1:'ll_pkts',2:'l2cap_pkts',3:'smp_pkts',4:'att_pkts',
                5:'test_legency_pkts',6:'test_sc_pkts'}
        sul=Bluetooth_SUL(driver,address,iat,rat,dev['role'],dev['rx_len'],dev['tx_len'],
            Path(dev['config_file']).stem,str(output/'keys_PRIVATE.txt'),
            layers[dev['packet_layer']],dev['config_file'],
            return_handle_layer=[layers[n] for n in dev['return_handle_layer']],
            send_handle_layer=[layers[n] for n in dev['send_handle_layer']],
            passkey_entry=True, passkey_provider=stage339_provider, auto_discover_fn=refresh,
            refresh_interval=dev.get('refresh_interval',900))
        if args.target == PHASE3_NAME:
            if args.phase3_followup_address:
                from BSFuzz.srcs.Send_Packet.passkey_phase3_followup import Phase3IRKAddressFollowupSession
                session_class = Phase3IRKAddressFollowupSession
            else:
                session_class = Phase3IRKMutationSession
            session=session_class(sul,mutation_bytes=data,
                stage_timeout=args.stage_timeout,
                responder_timeout=max(12.0,args.stage_timeout), settle_seconds=0)
            trace=session.run_probe()
            if trace['status'] in ('phase3_mutation_sent_host_only',
                                   'phase3_mutation_and_address_sent_host_only'):
                trace['observation'] = passive_encrypted_observation(sul,args.observe_seconds)
        else:
            if args.confirm_followup_random:
                trace=execute_early(sul,point=point,seed_bytes=data,
                    stage_timeout=args.stage_timeout,
                    observation_timeout=args.observe_seconds,
                    observer=continue_confirm_with_reference_random)
                # Obtain evidence from observer OR its in-memory partial record,
                # which survives an exception after the Random driver send.
                followup = (getattr(sul, 'stage335_confirm_followup_evidence', None)
                            or trace.get('observation', {}))
                trace['confirm_followup_evidence'] = {
                    k: followup.get(k) for k in (
                        'outcome', 'reference_random_transmission',
                        'reference_random_driver_send_returned',
                        'reference_random_sha256', 'further_smp_suffix_sent')}
                if followup.get('reference_random_driver_send_returned'):
                    trace['continuation'] = 'one_original_random_after_mutated_confirm'
                elif followup.get('reference_random_transmission') == 'attempted':
                    trace['continuation'] = 'reference_random_driver_send_attempted_result_unknown'
                elif followup:
                    trace['continuation'] = 'reference_random_not_attempted'
                else:
                    trace['continuation'] = 'followup_progress_unknown_no_evidence' 
            else:
                trace=execute_early(sul,point=point,seed_bytes=data,
                    stage_timeout=args.stage_timeout,
                    observation_timeout=args.observe_seconds)
    except KeyboardInterrupt:
        trace['status']='interrupted'
        trace['error_reason']='keyboard_interrupt'
        raise
    except Exception as exc:
        trace['status']='not_completed'
        trace['error_reason']=getattr(exc,'reason',type(exc).__name__)
        trace['failure_phase']='startup_or_transport'
    finally:
        trace['elapsed_ms']=round((time.monotonic()-started)*1000,3)
        trace['completed_utc']=datetime.now(timezone.utc).isoformat()
        if sul is not None:
            trace['central_address_for_esp32_correlation']=sul.master_address
            trace['device_advertising_address']=sul.advertiser_address
        path=output/'probe_result.json'
        path.write_text(json.dumps(trace,indent=2,sort_keys=True)+'\n')
        if driver is not None:
            driver.close()
        print('PROBE_RESULT='+str(path),flush=True)
        for k in ('status','stage','prefix_verified_rounds','mutation_transmission',
                  'device_observation','error_reason'):
            print(k+':',trace.get(k),flush=True)
        print('No spec verdict, vulnerability, or air delivery claimed.',flush=True)
    return 0 if trace['status'] in ('observation_recorded','phase3_mutation_sent_host_only',
                                     'phase3_mutation_and_address_sent_host_only') else 2

if __name__=='__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('INTERRUPTED: private result may contain a partial attempt.',file=sys.stderr)
        sys.exit(130)
