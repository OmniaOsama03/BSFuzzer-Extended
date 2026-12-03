#!/usr/bin/env python3
"""Conservative Just Works ESP-IDF device-event evidence; no radio or mutations.

This records only states directly supported by a single ESP32 log excerpt.
It does NOT infer intermediate SMP/LL state coverage or count transitions from
an ESP-IDF application callback. A complete comparative analysis requires
independently reviewed host RX/cryptographic evidence in both modes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from srcs.Test_Seq_Generation.pairing_coverage_model import CoverageTracker

MAC=r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}'
CONNECTED=re.compile(r'\bSEC_GATTS_DEMO:\s*Connected,\s*conn_id\s+\d+,\s*remote\s+('+MAC+r')\b',re.I)
AUTH=re.compile(r'\bSEC_GATTS_DEMO:\s*Authentication complete,\s*addr_type\s+\d+,\s*addr\s+('+MAC+r')\b',re.I)
DISCONNECT=re.compile(r'\bSEC_GATTS_DEMO:\s*Disconnected,\s*remote\s+('+MAC+r')\b',re.I)
SUCCESS=re.compile(r'\bSEC_GATTS_DEMO:\s*Pairing successfully,\s*auth_mode\s+(\S+)',re.I)
FAIL=re.compile(r'\bSEC_GATTS_DEMO:\s*Pairing failed,\s*reason\s+0x[0-9a-fA-F]+',re.I)
PASSKEY=re.compile(r'\bSEC_GATTS_DEMO:\s*Passkey (?:notify|request)\b',re.I)
JW_AUTH={'ESP_LE_AUTH_REQ_SC_BOND','ESP_LE_AUTH_REQ_SC_ONLY'}


def review(log_path, central):
    log_path=Path(log_path).expanduser().resolve()
    if not re.fullmatch(MAC,central,re.I):
        raise ValueError('Central address must be six colon-separated hex octets')
    central=central.lower()
    raw=log_path.read_bytes()
    if not raw:raise ValueError('ESP32 log is empty')
    lines=raw.decode('utf-8','replace').splitlines()
    starts=[i for i,l in enumerate(lines) if (m:=CONNECTED.search(l)) and m.group(1).lower()==central]
    if len(starts)!=1:
        raise ValueError(f'Expected one fresh Connected event for {central}; found {len(starts)}. Isolate one attempt.')
    begin=starts[0]
    # Never borrow auth evidence from a subsequent connection, even if another MAC.
    end=next((i for i in range(begin+1,len(lines)) if CONNECTED.search(lines[i])),len(lines))
    section=lines[begin:end]
    if any(PASSKEY.search(l) for l in section):
        raise ValueError('Passkey event observed; cannot classify as Just Works')
    auth_indices=[i for i,l in enumerate(section) if (m:=AUTH.search(l)) and m.group(1).lower()==central]
    succ=[(i,m.group(1)) for i,l in enumerate(section) if (m:=SUCCESS.search(l))]
    fails=[i for i,l in enumerate(section) if FAIL.search(l)]
    if len(succ)+len(fails)>1:raise ValueError('Ambiguous multiple pairing results in one connection')
    if succ:
        i,authmode=succ[0]
        if authmode not in JW_AUTH:raise ValueError('Not SC Just Works: unexpected auth_mode='+authmode)
        if not any(j<i for j in auth_indices):raise ValueError('Pairing success requires preceding same-central authentication callback')
    if fails and not any(j<fails[0] for j in auth_indices):
        raise ValueError('Pairing failure requires preceding same-central authentication callback')
    evidence=str(log_path)+'#sha256='+hashlib.sha256(raw).hexdigest()
    cov=CoverageTracker('sc')
    cov.credit('connected',source='esp32_serial',artifact=evidence,observed=True)
    if succ:cov.credit('device_auth_success',source='esp32_serial',artifact=evidence,observed=True)
    if fails:cov.credit('pairing_failed',source='esp32_serial',artifact=evidence,observed=True)
    if any((m:=DISCONNECT.search(l)) and m.group(1).lower()==central for l in section):
        cov.credit('disconnected',source='esp32_serial',artifact=evidence,observed=True)
    out=cov.report()
    out.update({'kind':'stage339_justworks_esp32_serial_lower_bound',
                'esp32_log_sha256':hashlib.sha256(raw).hexdigest(),
                'central':central,
                'auth_mode':succ[0][1] if succ else None,
                'device_result':'SUCCESS' if succ else 'PAIRING_FAILED' if fails else 'INCOMPLETE',
                'final_comparative_coverage_valid':False,
                'caveat':'ESP32 application events cannot prove intermediate SMP states/edges or RF delivery; no edge credited'})
    return out


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--esp32-log',required=True,type=Path)
    p.add_argument('--central',required=True)
    args=p.parse_args(argv)
    try:out=review(args.esp32_log,args.central)
    except (OSError,ValueError) as e:
        print('GATE: STOP / JUST WORKS EVIDENCE:',e,file=sys.stderr);return 2
    print('JUST WORKS COVERAGE (READ-ONLY DEVICE-EVENT LOWER BOUND)')
    print(json.dumps(out,indent=2))
    print('GATE: REVIEWED / FINAL_COMPARATIVE_COVERAGE_NOT_ESTABLISHED')
    return 0
if __name__=='__main__':sys.exit(main())
