#!/usr/bin/env python3
"""Execute ONE eligible original early state-mutation seed, not a whole campaign.

An original state seed is replayed from a FRESH connection without inserting a
Passkey prefix/round, rescheduling its tokens, or appending a canonical suffix.
Original encryption-dependent/cryptographic paths remain visible but BLOCKED.
This is early-state probing, NOT proof of Passkey authenticated-state coverage.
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
for folder in (ROOT, ROOT/'libs', ROOT/'libs'/'boofuzz'):
    sys.path.insert(0, str(folder))
import plan_stage33_mutations as planner
import review_stage33_execution as reviewer
from srcs.Send_Packet.passkey_state_probe import (
    validate_path, execute_state_path, StateProbeError,
)


def select_state(*, plan_dir, state_index, max_steps=20):
    verified = reviewer.inspect(Path(plan_dir))
    cfg = json.loads(planner.CONFIG.read_text())
    source = planner.resolve_config_path(
        cfg['semfuzz']['state_seed_file_path'], cfg['llm']['model_provider'])
    seeds = json.loads(source.read_text())
    if type(state_index) is not int or not 1 <= state_index <= len(seeds):
        raise ValueError('State index outside the 350 original seed entries')
    if len(seeds) != len(verified['state_rows']):
        raise ValueError('State seed count disagrees with reviewed plan')
    original = seeds[state_index-1]
    row = verified['state_rows'][state_index-1]
    if (row.get('path_unmodified') != original['path'] or
            row.get('packet_name_unmodified') != original['packet_name'] or
            row.get('state_seed_index_1_based') != state_index or
            row.get('execution_authorized') is not False):
        raise ValueError('Original state path disagrees with reviewed inventory')
    # Validate the entire source string before the first BLE operation.
    tokens = validate_path(original['path'], max_steps=max_steps)
    return {'kind':'stage337_exact_original_early_state_development_probe',
            'schema_version':1, 'state_seed_index_1_based':state_index,
            'original_seed_unmodified':original, 'original_tokens':list(tokens),
            'source_seed_file':str(source), 'source_seed_sha256':planner.digest(source),
            'source_plan_dir':str(Path(plan_dir).resolve()),
            'source_plan_summary_sha256':planner.digest(Path(plan_dir)/'summary.json'),
            'source_code_sha256': {
                str(p.relative_to(ROOT)):planner.digest(p) for p in (
                    ROOT/'srcs/Send_Packet/passkey_state_probe.py',
                    ROOT/'srcs/Send_Packet/Bluetooth_SUL.py',
                    ROOT/'scripts/run_stage337_state.py')},
            'policy': {
                'starting_context':'new_unencrypted_link_no_authenticated_passkey_prefix',
                'path':'original_exact_order_no_added_packets',
                'payloads':'inherited_packet_templates_no_seed_rewriting',
                'post_state_seed':'observe_only_no_suffix_or_retry',
                'generation':'existing_350_original_sequences_only',
                'coverage':'not_assessed_no_passkey_auth_state_coverage_claim',
                'compliance':'not_evaluated', 'air_delivery':'not_proven',
            }}


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--live', action='store_true')
    ap.add_argument('--plan-dir', type=Path, required=True)
    ap.add_argument('--state-index', type=int, required=True)
    ap.add_argument('--max-steps', type=int, default=20)
    ap.add_argument('--observe-seconds', type=float, default=2.0)
    ap.add_argument('--ack-one-live-state', action='store_true')
    args=ap.parse_args(argv)
    if not 0 < args.observe_seconds <= 30:
        ap.error('Observation window must be in (0,30] seconds')
    try:
        plan=select_state(plan_dir=args.plan_dir, state_index=args.state_index,
                          max_steps=args.max_steps)
    except (StateProbeError, ValueError, KeyError, OSError, TypeError) as exc:
        print('GATE: STOP / STATE SEED NOT AUTHORIZED: ' + str(exc))
        return 2
    plan['observation_window_seconds_per_step']=args.observe_seconds
    plan['policy']['stop_on_inconclusive_link_state_before_next_token']=True
    print('STAGE 3.3.7 STATE SEED PLAN')
    print(json.dumps(plan, indent=2), flush=True)
    if args.plan:
        print('GATE: READY (OFFLINE ONLY) — original eligible early-state path; no BLE.')
        return 0
    if not args.ack_one_live_state:
        ap.error('Live state execution requires --ack-one-live-state')
    # Identical device/serial prerequisites as the previously tested field runner.
    env={'BSFUZZ_PAIRING_TYPE':'sc_passkey','BSFUZZ_PACKET_LAYER':'6',
         'BSFUZZ_AUTO_DISCOVER':'1','BSFUZZ_TARGET_NAME':'ESP_BLE_SECURITY'}
    for k, expected in env.items():
        if os.environ.get(k) != expected:
            ap.error(f'{k} must equal {expected}')
    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Log_Config.logger_config import configure_logger
    from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target
    from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
    from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
    dev=config.device
    if (dev['pairing_type']!='sc_passkey' or dev['packet_layer']!=6 or
        int(dev['iat'])!=1 or int(dev['role'])!=1 or
        not {1,3} <= set(dev['return_handle_layer'])):
        ap.error('Unexpected device configuration; no BLE attempted')
    if not os.path.exists(dev['port_name']):
        ap.error('Dongle serial port missing')
    os.umask(0o077)
    output=Path.home()/'bsfuzzer_verification'/(
        'stage337_state_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    output.mkdir(parents=True,exist_ok=False,mode=0o700)
    plan['created_utc']=datetime.now(timezone.utc).isoformat()
    (output/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
    configure_logger(Path(dev['config_file']).stem,
                     str(output/'runtime_PRIVATE.log'),logging.WARNING)
    print('RUN_DIR='+str(output),flush=True)
    driver=sul=None
    started=time.monotonic()
    trace={'status':'not_started','sent_step_count':0,'steps':[],
           'stop_reason':'startup_not_completed'}
    try:
        driver=NRF52Dongle(port_name=dev['port_name'],logs_pcap=dev['logs_pcap'],
                           pcap_filename=str(output/'radio_PRIVATE.pcap'))
        iat,rat=int(dev['iat']),int(dev['rat'])
        def refresh(old_addr,old_rat):
            return discover_target(driver,target_name=dev['target_name'],
                previous_address=old_addr,previous_rat=old_rat,
                iat=iat,service_uuid=dev['target_service_uuid16'],
                timeout=dev['discovery_timeout'])
        address,rat=refresh(dev['advertiser_address'],rat)
        layer_names={0:'adv_pkts',1:'ll_pkts',2:'l2cap_pkts',3:'smp_pkts',
                     4:'att_pkts',5:'test_legency_pkts',6:'test_sc_pkts'}
        sul=Bluetooth_SUL(driver,address,iat,rat,dev['role'],dev['rx_len'],dev['tx_len'],
            Path(dev['config_file']).stem,str(output/'key_material_PRIVATE.txt'),
            layer_names[dev['packet_layer']],dev['config_file'],
            return_handle_layer=[layer_names[n] for n in dev['return_handle_layer']],
            send_handle_layer=[layer_names[n] for n in dev['send_handle_layer']],
            passkey_entry=True,auto_discover_fn=refresh,
            refresh_interval=dev.get('refresh_interval',900))
        trace=execute_state_path(sul,tuple(plan['original_tokens']),
                                 observation_seconds=args.observe_seconds)
    except KeyboardInterrupt:
        trace['status']='interrupted'
        trace['stop_reason']='keyboard_interrupt'
        raise
    except Exception as exc:
        trace['status']='not_completed'
        trace['stop_reason']=getattr(exc,'reason',type(exc).__name__)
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
        print('STATE_STATUS:',trace['status'],'SENT_STEPS:',trace.get('sent_step_count'),
              'REMAINING:',len(trace.get('unsent_suffix',[])),
              'STOP_REASON:',trace.get('stop_reason'),flush=True)
        print('No authenticated Passkey state, RF delivery or BLE fault verdict claimed.',flush=True)
    return 0 if trace['status']=='all_original_tokens_sent_host_only' else 2


if __name__=='__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('INTERRUPTED: partial evidence may be in private run folder.',file=sys.stderr)
        sys.exit(130)
