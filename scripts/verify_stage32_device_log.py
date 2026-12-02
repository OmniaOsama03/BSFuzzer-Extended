#!/usr/bin/env python3
"""Correlate a captured ESP-IDF authentication event with a Stage 3.2 host run.

The ESP32 UART monitor is authoritative for its OWN authentication-complete
status. This script never changes the host result or guesses from radio data.
It requires a unique central identity for the run, a matching address in an
ESP32 authentication event, and the expected successful authentication mode.
Manual review of event order and firmware remains necessary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

EXPECTED = 'ESP_LE_AUTH_REQ_SC_MITM_BOND'
MAC = re.compile(r'(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])', re.I)


def normalize_address(value):
    value = value.lower()
    if not MAC.fullmatch(value):
        raise ValueError('Invalid central address in host result')
    return value


def verify(host, text, *, evidence_sha256):
    if host.get('status') != 'host_complete_device_unverified':
        return {'verified': False, 'reason': 'host_stages_not_complete'}
    address = normalize_address(host.get('central_address_for_esp32_correlation', ''))
    lines = text.splitlines()
    matches = []
    for i, line in enumerate(lines):
        if 'Authentication complete' not in line:
            continue
        # Parse the ESP-IDF `addr` field, rather than any unrelated MAC in logs.
        m = re.search(r'\baddr\s+(' + MAC.pattern + r')', line, flags=re.I)
        if m and m.group(1).lower() == address:
            matches.append(i)
    if len(matches) != 1:
        return {'verified': False,
                'reason': ('matching_authentication_event_missing' if not matches
                           else 'ambiguous_multiple_matching_events'),
                'central_address': address,
                'evidence_sha256': evidence_sha256,
                'authentication_events_for_this_address': len(matches)}
    pos = matches[0]
    # ESP-IDF's gatt_security_server emits authentication complete then
    # `Pairing successfully, auth_mode ...` in the same event callback.
    # Stop if another authentication event begins before the success line.
    relevant = []
    for line in lines[pos+1:pos+8]:
        if 'Authentication complete' in line:
            break
        relevant.append(line)
    successful = [line for line in relevant
                  if 'Pairing successfully, auth_mode ' in line and EXPECTED in line]
    if len(successful) != 1:
        return {'verified': False, 'reason': 'matching_success_mode_not_observed',
                'central_address': address,
                'evidence_sha256': evidence_sha256,
                'authentication_events_for_this_address': 1}
    return {'verified': True,
            'reason': 'host_complete_and_correlated_esp32_sc_mitm_auth_success',
            'central_address': address,
            'auth_mode': EXPECTED,
            'authentication_events_for_this_address': 1,
            'evidence_sha256': evidence_sha256}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host-result', required=True, type=Path)
    parser.add_argument('--esp32-log', required=True, type=Path)
    parser.add_argument('--out', type=Path, help='Defaults to sibling device_verification.json')
    args = parser.parse_args()
    host = json.loads(args.host_result.read_text())
    raw = args.esp32_log.read_bytes()
    evidence = raw.decode('utf-8', errors='replace')
    report = verify(host, evidence, evidence_sha256=hashlib.sha256(raw).hexdigest())
    out = args.out or args.host_result.with_name('device_verification.json')
    out.write_text(json.dumps(report, indent=2) + '\n')
    out.chmod(0o600)
    print(json.dumps(report, indent=2))
    if not report['verified']:
        print('DEVICE-SIDE AUTHENTICATED PAIRING: NOT PROVEN')
        return 2
    print('DEVICE-SIDE AUTHENTICATED PAIRING: VERIFIED FOR CORRELATED LOG EVENT')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
