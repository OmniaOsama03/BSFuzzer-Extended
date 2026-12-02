#!/usr/bin/env python3
"""Stage 3.3.3: one opt-in Passkey Entry SMP field mutation on real ESP32.

Only original 16-octet SM_Random.random (round 1..20) or
SM_DHKey_Check.dhkey_check (after round 20) mutations are supported.
This is a ONE-CASE development probe, not the production fuzzing campaign.

Both modes verify the prior Stage 3.3.1 plan against the current checkout.
--plan never opens Bluetooth. --live requires explicit XML hash and consent,
then replays the unmutated Stage 3.2 prefix, injects exactly one mutation,
records observations and STOPS; it does not claim a spec violation.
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

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT, ROOT / 'libs', ROOT / 'libs' / 'boofuzz'):
    sys.path.insert(0, str(folder))

import plan_stage33_mutations as planner
import review_stage33_execution as reviewer
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import (
    TARGETS, InjectionPoint, MutationProbeError,
    execute_one_mutation, select_injection_point, validate_original_seed,
)
from BSFuzz.srcs.Test_Seq_Generation.xml_metadata_selection import select_xml_metadata
import xml.etree.ElementTree as ET


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def checked_plan(*, plan_dir, target, round_number, seed_index):
    """Bind an explicit CLI selection to one original 3.3.1 inventory row."""
    point = select_injection_point(target, round_number)
    verified = reviewer.inspect(plan_dir)
    cfg = json.loads(planner.CONFIG.read_text())
    seed_file = planner.resolve_config_path(
        cfg['semfuzz']['field_seed_file_path'], cfg['llm']['model_provider'])
    seeds = json.loads(seed_file.read_text())
    packet_name, layer, field = TARGETS[target]
    if not 1 <= seed_index <= len(seeds[packet_name]):
        raise ValueError(f'Seed index outside original {packet_name} dataset')
    original = seeds[packet_name][seed_index - 1]
    matches = [r for r in verified['field_rows']
               if r['step_index_0_based'] == point.token_index
               and r['seed_index_1_based'] == seed_index
               and r['selected_packet_key'] == packet_name]
    if len(matches) != 1 or matches[0]['mutation_unmodified'] != original:
        raise ValueError('Selected seed/position does not match verified planner; abort')
    if matches[0]['round_1_based'] != round_number:
        raise ValueError('Planner round mismatches requested injection point')
    if original[:3] != [packet_name, layer, field]:
        raise ValueError('Only the explicitly approved 16-byte SMP field is supported')
    return point, original, matches[0], seed_file, verified


def get_width_and_selection(target):
    cfg = json.loads(planner.CONFIG.read_text())
    configured = planner.resolve_config_path(
        cfg['semfuzz']['xml_file_path'], cfg['llm']['model_provider'])
    selected = select_xml_metadata(str(configured))
    packet_name, layer, field = TARGETS[target]
    # Mirror PacketDescriptionGenerator.get_field_bit_length without importing
    # Scapy (the read-only --plan command must not require BLE dependencies).
    root = ET.parse(selected.path).getroot()
    packets = root.findall(f".//packet[@name='{layer}']")
    width = f'Packet not found: {layer}'
    if packets:
        width = f'Field {field} not found in packet {layer}'
        for packet in packets:
            for item in packet.findall('.//field'):
                if item.get('name') == field:
                    bit_len = item.find('field_bit_length')
                    if bit_len is not None and bit_len.text:
                        return bit_len.text, selected
    return width, selected


def build_run_info(*, point, seed, row, seed_file, selected_xml, stage_timeout, observe_seconds):
    return {
        'schema_version': 1,
        'kind': 'stage33_3_single_original_seed_development_probe',
        'original_mutation': seed,
        'original_seed_index_1_based': row['seed_index_1_based'],
        'candidate_index_in_original_loop': row['candidate_index_in_current_field_loop'],
        'target': point.target,
        'round_1_based': point.round_index,
        'step_index_0_based': point.token_index,
        'unmutated_prerequisite_tokens': list(point.prefix),
        'unmutated_prerequisite_count': len(point.prefix),
        'xml_selection': {'source': selected_xml.source, 'path': selected_xml.path,
                          'sha256': selected_xml.sha256},
        'sources_sha256': {str(p.relative_to(ROOT)): digest(p) for p in (
            seed_file, planner.CONFIG, planner.FUZZER, planner.FULL_PAIRING,
            planner.PREFIX, planner.DEVICE,
            ROOT / 'srcs/Send_Packet/passkey_mutation_probe.py',
            ROOT / 'srcs/Send_Packet/Bluetooth_SUL.py',
            ROOT / 'srcs/Send_Packet/Packet_Constuction.py',
            ROOT / 'srcs/Send_Packet/BLE_SMP.py',
            ROOT / 'scripts/run_stage333_one_mutation.py',
        )},
        'policy': {
            'prefix': 'stage32_strict_unmutated_only',
            'mutation': 'exact_original_16_octets_in_one_smp_field',
            'mutation_tx': 'one_driver_send_attempt_no_application_retry',
            'after_mutation': 'observe_only_no_state_machine_updates_no_suffix',
            'on_timeout': 'unknown_not_a_vulnerability',
            'crypto': 'no_authentication_recomputation_after_mutation',
            'air_delivery': 'not_proven_by_host_send',
            'device_verification': 'external_esp32_monitor_only',
            'test_scope': 'development_not_final_fuzzing_comparison',
        },
        'timeouts': {'per_unmutated_smp_exchange': stage_timeout,
                     'after_mutation_observe_seconds': observe_seconds},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan', action='store_true', help='No hardware; report exact selection and XML readiness')
    mode.add_argument('--live', action='store_true', help='Explicit exactly one hardware mutation attempt')
    parser.add_argument('--plan-dir', type=Path, required=True, help='Existing verified 3.3.1 plan directory')
    parser.add_argument('--target', choices=tuple(TARGETS), required=True)
    parser.add_argument('--round', dest='round_number', type=int, help='1..20 for random only')
    parser.add_argument('--seed-index', type=int, required=True, help='1-based index in original seed list')
    parser.add_argument('--stage-timeout', type=float, default=8.0)
    parser.add_argument('--observe-seconds', type=float, default=8.0)
    args = parser.parse_args(argv)
    if args.stage_timeout <= 0 or args.observe_seconds <= 0:
        parser.error('Timeouts must be positive')
    try:
        point, seed, row, seed_file, verified = checked_plan(
            plan_dir=args.plan_dir, target=args.target,
            round_number=args.round_number, seed_index=args.seed_index)
        width, xml = get_width_and_selection(args.target)
        try:
            seed_bytes = validate_original_seed(seed, target=args.target, xml_width=width)
            preflight = 'ready'
        except MutationProbeError as exc:
            preflight = 'blocked:' + exc.reason
            seed_bytes = None
    except (ValueError, KeyError, FileNotFoundError, MutationProbeError) as exc:
        parser.error(str(exc))

    selection = build_run_info(
        point=point, seed=seed, row=row, seed_file=seed_file,
        selected_xml=xml, stage_timeout=args.stage_timeout,
        observe_seconds=args.observe_seconds)
    selection['planning_report'] = str(verified['plan_dir'])
    selection['planner_xml_precheck'] = row['xml_precheck']
    selection['active_xml_precheck'] = preflight
    print('STAGE 3.3.3 EXPLICIT ONE-MUTATION PLAN', flush=True)
    print(json.dumps({k: selection[k] for k in (
        'original_mutation', 'original_seed_index_1_based',
        'candidate_index_in_original_loop', 'target', 'round_1_based',
        'step_index_0_based', 'unmutated_prerequisite_count',
        'planner_xml_precheck', 'active_xml_precheck', 'xml_selection', 'policy')}, indent=2), flush=True)
    if args.plan:
        print('PLAN ONLY: no Bluetooth, no device discovery, no API calls, no files written.', flush=True)
        return 0
    if preflight != 'ready':
        parser.error(f'Active XML preflight blocked: {preflight}. No BLE attempted.')
    if xml.source != 'explicit_development_override':
        parser.error('Live test requires explicitly selected hash-checked Stage 2 XML metadata; refusing default XML')
    needed = {'BSFUZZ_PAIRING_TYPE': 'sc_passkey',
              'BSFUZZ_PACKET_LAYER': '6',
              'BSFUZZ_AUTO_DISCOVER': '1',
              'BSFUZZ_TARGET_NAME': 'ESP_BLE_SECURITY'}
    for key, expected in needed.items():
        if os.environ.get(key) != expected:
            parser.error(f'Set {key}={expected} explicitly before --live')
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
            or not {1, 3} <= set(dev['return_handle_layer'])):
        parser.error('Runtime device must be static-random central with LL/SMP handlers, sc_passkey layer 6')
    if not os.path.exists(dev['port_name']):
        parser.error(f'Dongle serial port is missing: {dev["port_name"]}')
    # Any generated key/PCAP/log file remains PRIVATE, OUTSIDE the repo.
    os.umask(0o077)
    output = Path.home() / 'bsfuzzer_verification' / (
        'stage333_one_mutation_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    selection['created_utc'] = datetime.now(timezone.utc).isoformat()
    selection['environment'] = {
        'python': sys.version, 'platform': platform.platform(),
        'target_name': dev['target_name'],
        'dongle_port': dev['port_name'],
        'device_firmware': 'verify_separately_on_windows',
    }
    (output / 'plan.json').write_text(json.dumps(selection, indent=2) + '\n')
    print('RUN_DIR=' + str(output), flush=True)
    print('WARNING: Real BLE mutation will be transmitted once. Monitor ESP32 on Windows.', flush=True)
    configure_logger(Path(dev['config_file']).stem, str(output / 'runtime_PRIVATE.log'), logging.WARNING)
    trace = {'status': 'not_started', 'mutation_transmission': 'not_attempted',
             'error_reason': None}
    driver = None
    sul = None
    started = time.monotonic()
    try:
        driver = NRF52Dongle(port_name=dev['port_name'], logs_pcap=dev['logs_pcap'],
                             pcap_filename=str(output / 'radio_PRIVATE.pcap'))
        iat, rat = int(dev['iat']), int(dev['rat'])
        def refresh(previous_address, previous_rat):
            return discover_target(driver, target_name=dev['target_name'],
                previous_address=previous_address, previous_rat=previous_rat,
                iat=iat, service_uuid=dev['target_service_uuid16'],
                timeout=dev['discovery_timeout'])
        address, rat = refresh(dev['advertiser_address'], rat)
        layers = {0:'adv_pkts', 1:'ll_pkts', 2:'l2cap_pkts', 3:'smp_pkts',
                  4:'att_pkts', 5:'test_legency_pkts', 6:'test_sc_pkts'}
        sul = Bluetooth_SUL(driver, address, iat, rat, dev['role'],
            dev['rx_len'], dev['tx_len'], Path(dev['config_file']).stem,
            str(output / 'key_material_PRIVATE.txt'), layers[dev['packet_layer']],
            dev['config_file'], return_handle_layer=[layers[n] for n in dev['return_handle_layer']],
            send_handle_layer=[layers[n] for n in dev['send_handle_layer']],
            passkey_entry=True, passkey_provider=stage339_provider, auto_discover_fn=refresh,
            refresh_interval=dev.get('refresh_interval',900))
        trace = execute_one_mutation(sul, point=point, seed_bytes=seed_bytes,
            stage_timeout=args.stage_timeout, observation_timeout=args.observe_seconds)
    except KeyboardInterrupt:
        trace['status'] = 'interrupted'
        trace['error_reason'] = 'keyboard_interrupt'
        raise
    except Exception as exc:
        trace['status'] = 'not_completed'
        trace['error_reason'] = type(exc).__name__
        trace['failure_phase'] = 'startup_or_transport'
    finally:
        trace['elapsed_ms'] = round((time.monotonic() - started)*1000,3)
        trace['completed_utc'] = datetime.now(timezone.utc).isoformat()
        if sul is not None:
            trace['central_address_for_esp32_correlation'] = sul.master_address
            trace['device_advertising_address'] = sul.advertiser_address
        path = output / 'probe_result.json'
        path.write_text(json.dumps(trace, indent=2, sort_keys=True) + '\n')
        if driver is not None:
            driver.close()
        print('PROBE_RESULT=' + str(path), flush=True)
        for name in ('status', 'stage', 'prefix_verified_rounds',
                     'mutation_transmission', 'device_observation', 'error_reason'):
            print(name + ':', trace.get(name), flush=True)
        print('No Bluetooth spec verdict, vulnerability, or on-air delivery claimed.', flush=True)
    return 0 if trace['status'] == 'observation_recorded' else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('INTERRUPTED: see private run result; no device compliance verdict.', file=sys.stderr)
        sys.exit(130)
