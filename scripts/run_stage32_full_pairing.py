#!/usr/bin/env python3
"""Stage 3.2: one *unmutated*, opt-in, real ESP32 Passkey Entry reference attempt.

This invokes Bluetooth_SUL.run_full_passkey_pairing() from the integrated
code.  The original mutation generation, Just Works, and original LLM/Oracle
are NOT involved.  It is a development verification, NOT a final experiment.

The host CANNOT read ESP32's AUTH_CMPL_EVT over the Nordic radio.  Device-side
success must be correlated manually with the Windows ESP-IDF serial monitor.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import logging
import platform
import time
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT, ROOT / 'libs', ROOT / 'libs' / 'boofuzz'):
    sys.path.insert(0, str(folder))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def plan():
    from BSFuzz.srcs.Send_Packet.passkey_complete import STAGE31_PREFIX
    return {
        'test_kind': 'unmutated_sc_passkey_full_host_sequence',
        'prefix_tokens': len(STAGE31_PREFIX),
        'verification_stages': [
            '20 f4 rounds', 'peer f6 DHKey Check',
            'LL_ENC_REQ/RSP', 'encrypted LL_START_ENC_REQ/RSP',
            'negotiated responder and initiator Phase 3 key messages',
            'ESP32 AUTH_CMPL success: external verification required',
        ],
        'intentionally_unchanged': [
            'Pairing Request key masks (0x0f/0x0f)',
            'original mutation seeds', 'original Just Works path',
            'original LLM/Oracle',
        ],
        'scope': 'development_reference_pairing_not_fuzzing_or_bonding_proof',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    flag = parser.add_mutually_exclusive_group(required=True)
    flag.add_argument('--plan', action='store_true', help='No hardware, no output files')
    flag.add_argument('--live', action='store_true', help='Explicit one-attempt hardware test')
    parser.add_argument('--stage-timeout', type=float, default=8.,
                        help='Seconds allowed per LL/DHKey stage in development test')
    parser.add_argument('--responder-timeout', type=float, default=12.,
                        help='Seconds allowed for negotiated responder keys')
    parser.add_argument('--settle-seconds', type=float, default=8.,
                        help='Development-only post-distribution observation window')
    args = parser.parse_args()
    print('STAGE 3.2 REFERENCE PAIRING PLAN', flush=True)
    print(json.dumps(plan(), indent=2), flush=True)
    if args.plan:
        print('PLAN ONLY: no BLE, key input, output files or API calls')
        return 0

    expected = {'BSFUZZ_PAIRING_TYPE': 'sc_passkey',
                'BSFUZZ_PACKET_LAYER': '6',
                'BSFUZZ_AUTO_DISCOVER': '1'}
    for name, value in expected.items():
        if os.environ.get(name) != value:
            parser.error(f'Set {name}={value} explicitly for this test')

    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Log_Config.logger_config import configure_logger
    from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target
    from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
    from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
    from BSFuzz.srcs.Send_Packet.passkey_complete import FullPairingError

    dev = config.device
    if dev['pairing_type'] != 'sc_passkey' or dev['packet_layer'] != 6:
        parser.error('Passkey Entry is not the configured SUL execution path')
    if int(dev['iat']) != 1 or int(dev['role']) != 1:
        parser.error('This reference implementation requires central with static-random address (iat=1)')
    if not ({1, 3} <= set(dev['return_handle_layer'])):
        parser.error('LL and SMP receive handlers (1 and 3) must be enabled')

    run_dir = Path.home() / 'bsfuzzer_verification' / (
        'stage32_pairing_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    run_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chmod(run_dir, 0o700)
    result_path = run_dir / 'host_result.json'
    properties = plan()
    properties['created_utc'] = datetime.now(timezone.utc).isoformat()
    properties['sources'] = {
        relative: digest(ROOT / relative) for relative in (
            'srcs/Send_Packet/Bluetooth_SUL.py',
            'srcs/Send_Packet/passkey_complete.py',
            'srcs/Send_Packet/passkey_prefix.py',
            'srcs/Send_Packet/Packet_Constuction.py',
            'srcs/Send_Packet/BLE_SMP.py',
            'srcs/Send_Packet/BLE_LL.py',
            'srcs/Config_File/Esp32/config.py',
            'scripts/run_stage32_full_pairing.py',
            'libs/ble_decrypter/utils/key.py',
            'libs/ble_decrypter/utils/kdf.py',
            'libs/ble_decrypter/utils/ll_enc.py',
        )
    }
    properties['runtime'] = {
        'python': sys.version, 'platform': platform.platform(),
        'pairing_type': dev['pairing_type'],
        'packet_layer': dev['packet_layer'],
        'role': dev['role'], 'iat': dev['iat'],
        'rat_initial': dev['rat'],
        'target_name': dev['target_name'],
        'target_address_is_discovered': True,
        'requested_init_and_resp_key_masks': '0x0f/0x0f',
        'firmware_source_or_build_hash': 'record_from_windows_esp_idf_separately',
    }
    properties['timeouts'] = dict(stage=args.stage_timeout,
                                   responder=args.responder_timeout,
                                   settle=args.settle_seconds)
    properties['device_side_authentication'] = 'not_observed_by_this_program'
    (run_dir / 'plan.json').write_text(json.dumps(properties, indent=2) + '\n')
    os.chmod(run_dir / 'plan.json', 0o600)
    logger_name = Path(dev['config_file']).stem
    configure_logger(logger_name, str(run_dir / 'runtime_private.log'), logging.WARNING)
    driver = None
    sul = None
    report = None
    print('RUN_DIR=' + str(run_dir), flush=True)
    print('ESP32: keep the Windows serial monitor open for this exact pairing attempt.', flush=True)
    print('Do not upload raw PCAP, key file, or terminal logs to GitHub.', flush=True)
    try:
        driver = NRF52Dongle(
            port_name=dev['port_name'], logs_pcap=dev['logs_pcap'],
            pcap_filename=str(run_dir / 'radio_PRIVATE.pcap'),
        )
        iat, rat = int(dev['iat']), int(dev['rat'])
        address = dev['advertiser_address']

        def refresh(last_address, last_type):
            return discover_target(
                driver, target_name=dev['target_name'],
                previous_address=last_address, previous_rat=last_type,
                iat=iat, service_uuid=dev['target_service_uuid16'],
                timeout=dev['discovery_timeout'],
            )

        address, rat = refresh(address, rat)
        layers = {0: 'adv_pkts', 1: 'll_pkts', 2: 'l2cap_pkts',
                  3: 'smp_pkts', 4: 'att_pkts', 5: 'test_legency_pkts',
                  6: 'test_sc_pkts'}
        sul = Bluetooth_SUL(
            driver, address, iat, rat, dev['role'], dev['rx_len'], dev['tx_len'],
            logger_name, str(run_dir / 'key_material_PRIVATE.txt'),
            layers[dev['packet_layer']], dev['config_file'],
            return_handle_layer=[layers[x] for x in dev['return_handle_layer']],
            send_handle_layer=[layers[x] for x in dev['send_handle_layer']],
            passkey_entry=True, auto_discover_fn=refresh,
            refresh_interval=dev.get('refresh_interval', 900),
        )
        # SUL.data_prepare() reuses a static-random central identity during
        # this SUL lifetime. It is the normal library implementation, not a diagnostic
        # monkeypatch.  DO NOT call sul.post() here: premature termination was
        # a known defect in the earlier standalone diagnostic.
        started_at = time.monotonic()
        report = sul.run_full_passkey_pairing(
            stage_timeout=args.stage_timeout,
            responder_timeout=args.responder_timeout,
            settle_seconds=args.settle_seconds,
        )
        data = report.to_dict()
        data['elapsed_ms'] = round((time.monotonic() - started_at) * 1000, 3)
        data['completed_utc'] = datetime.now(timezone.utc).isoformat()
        data['central_address_for_esp32_correlation'] = sul.master_address
        data['target_random_address'] = sul.advertiser_address
        result_path.write_text(json.dumps(data, indent=2) + '\n')
        os.chmod(result_path, 0o600)
        print('\nFULL PAIRING HOST CHECKPOINTS', flush=True)
        for name in ('status', 'stage', 'rounds_verified',
                     'responder_dhkey_verified', 'encryption_verified',
                     'phase3_host_observed', 'device_authentication_verified',
                     'error_reason'):
            print(f'{name}: {data.get(name)}', flush=True)
        print('HOST_RESULT=' + str(result_path), flush=True)
        if report.status == 'host_complete_device_unverified':
            print('HOST STAGES COMPLETE; pairing/bonding NOT YET PROVEN.', flush=True)
            print('Check ESP32 monitor for SAME central address and:', flush=True)
            print('Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_MITM_BOND', flush=True)
            return 0  # Host milestones succeeded; not proof of device bonding
        print('REFERENCE PAIRING DID NOT COMPLETE; inspect status and ESP32 monitor.', flush=True)
        return 2
    finally:
        if driver is not None:
            driver.close()


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('INTERRUPTED: no pairing completion claim.', file=sys.stderr)
        sys.exit(130)
