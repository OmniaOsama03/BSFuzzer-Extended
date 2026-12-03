#!/usr/bin/env python3
"""Strict read-only Just Works host + ESP32 reference-trace coverage.

Only checked RX events and explicit host cryptographic checks are credited.
The ESP32 serial excerpt must independently identify one successful Just Works
connection for the same central address. This is *development evidence*, NOT
an RF-delivery verdict, oracle, or a final equal-budget coverage comparison.

No BLE I/O, no seed rewriting, no effect on pairing cryptography or fuzzing.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.review_stage339_justworks_esp32 import review as review_esp32, MAC
from srcs.Test_Seq_Generation.pairing_coverage_model import CoverageTracker

# The literal host messages correspond to independently received peer packets
# and cryptographic verification in ble_secure_connections_pairing_test.py.
# A TX-only line never satisfies any checkpoint below.
CHECKS = (
    ('link', re.compile(r'^BLE link established\s*$')),
    ('negotiated', re.compile(r'^SC pairing response accepted; continuing automatically\.\s*$')),
    ('public_key', re.compile(r'^RX\s+.*\bSM_Public_Key\b')),
    ('confirm', re.compile(r'^RX\s+.*\bSM_Confirm\b')),
    ('random', re.compile(r'^RX\s+.*\bSM_Random\b')),
    ('confirm_verified', re.compile(r'^Peer confirm verified\.\s*$')),
    ('dhkey_rx', re.compile(r'^RX\s+.*\bSM_DHKey_Check\b')),
    ('dhkey_verified', re.compile(r'^Both DHKey checks verified\.\s*$')),
    ('enc_response', re.compile(r'^RX\s+.*\bLL_ENC_RSP\b')),
    ('enc_start_response', re.compile(r'^RX\s+.*\bLL_START_ENC_RSP\b')),
    ('encryption_verified', re.compile(r'^SUCCESS: LE Secure Connections encryption handshake completed!\s*$')),
)
STATES_TO_CHECKPOINT = (
    ('connected', 'link'),
    ('pairing_negotiated', 'negotiated'),
    ('peer_public_key', 'public_key'),
    ('justworks_confirm_exchange', 'confirm'),
    ('justworks_confirm_verified', 'confirm_verified'),
    ('responder_dhkey_verified', 'dhkey_verified'),
    ('link_encrypted', 'encryption_verified'),
)
EDGES = (
    ('connected', 'pairing_negotiated'),
    ('pairing_negotiated', 'peer_public_key'),
    ('peer_public_key', 'justworks_confirm_exchange'),
    ('justworks_confirm_exchange', 'justworks_confirm_verified'),
    ('justworks_confirm_verified', 'responder_dhkey_verified'),
    ('responder_dhkey_verified', 'link_encrypted'),
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def review(host_log: Path, esp32_log: Path, central: str) -> dict:
    if not re.fullmatch(MAC, central, flags=re.I):
        raise ValueError('Central address must be six colon-delimited hex octets')
    central = central.lower()
    host_log = Path(host_log).expanduser().resolve()
    esp32_log = Path(esp32_log).expanduser().resolve()
    if host_log == esp32_log:
        raise ValueError('Host and ESP32 evidence must come from different files')
    host_raw = host_log.read_bytes()
    if not host_raw:
        raise ValueError('Empty host trace')
    lines = host_raw.decode('utf-8', errors='replace').splitlines()
    # Fail closed on ambiguous appended runs; isolate one actual connection.
    if sum(bool(re.search(r'^BLE link established\s*$', line)) for line in lines) != 1:
        raise ValueError('Expected exactly one established host link; isolate one attempt')
    if 'Enter the 6-digit passkey' in '\n'.join(lines):
        raise ValueError('Passkey prompt in Just Works host trace')
    # Associate the recorded host central with the independently checked ESP32
    # application address. We deliberately do NOT infer it from an old default.
    bindings = re.findall(r"Check ESP32 COM\d+ monitor for a NEW 'Pairing successfully' message for (" + MAC + r')\b', '\n'.join(lines), flags=re.I)
    if len(bindings) != 1 or bindings[0].lower() != central:
        raise ValueError('Host log lacks a unique success-check binding for the selected central')
    dev = review_esp32(esp32_log, central)
    if dev['device_result'] != 'SUCCESS':
        raise ValueError('No correlated successful Just Works device authentication')
    # Require every *individual* item, in order: an encryption success line by
    # itself is insufficient, as is any TX line. A missing marker always STOPs.
    offsets = {}
    start = 0
    for label, regex in CHECKS:
        matches = [i for i in range(start, len(lines)) if regex.search(lines[i])]
        if not matches:
            raise ValueError('Missing or out-of-order strict host checkpoint: ' + label)
        offsets[label] = matches[0]
        start = matches[0] + 1
    artifact = str(host_log) + '#sha256=' + digest(host_raw)
    device_artifact = str(esp32_log) + '#sha256=' + dev['esp32_log_sha256']
    cov = CoverageTracker('sc')
    for state, checkpoint in STATES_TO_CHECKPOINT:
        cov.credit(state, source='strict_host_rx', artifact=artifact + '#' + checkpoint,
                   observed=True)
    for before, after in EDGES:
        cov.edge(before, after, source='strict_host_rx', artifact=artifact, observed=True)
    # The device evidence is independent of the host *log source*, not
    # cryptographically authenticated device identity or an RF capture.
    cov.credit('device_auth_success', source='esp32_serial', artifact=device_artifact, observed=True)
    if 'disconnected' in dev['state_ids']:
        cov.credit('disconnected', source='esp32_serial', artifact=device_artifact, observed=True)
    out = cov.report()
    out.update({
        'kind': 'stage3310_justworks_strict_host_plus_esp32_development',
        'host_log_sha256': digest(host_raw), 'esp32_log_sha256': dev['esp32_log_sha256'],
        'central': central, 'device_auth_mode': dev['auth_mode'],
        'host_strict_checkpoints': list(offsets), 'host_checkpoints_line_numbers': {k: v + 1 for k, v in offsets.items()},
        'device_correlation': 'one_matching_Just_Works_success_record',
        'evidence_restrictions': ['no_TX_only_state_or_transition_credit', 'no_inferred_phase3',
                                  'no_inferred_host_complete', 'not_independent_RF_capture'],
        'final_comparative_coverage_valid': False,
        'reason': 'No equal-time, equal-case-budget multi-seed JustWorks/Passkey experiment demonstrated',
    })
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host-log', type=Path, required=True)
    p.add_argument('--esp32-log', type=Path, required=True)
    p.add_argument('--central', required=True)
    args = p.parse_args(argv)
    try:
        result = review(args.host_log, args.esp32_log, args.central)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print('GATE: STOP / JUST WORKS HOST TRACE: ' + str(exc), file=sys.stderr)
        return 2
    print('STAGE 3.3.10 JUST WORKS HOST + DEVICE COVERAGE (DEVELOPMENT ONLY)')
    print(json.dumps(result, indent=2))
    print('GATE: VERIFIED HOST CHECKPOINTS + MATCHING DEVICE EVENT; FINAL COMPARISON NOT ESTABLISHED')
    return 0

if __name__ == '__main__':
    sys.exit(main())
