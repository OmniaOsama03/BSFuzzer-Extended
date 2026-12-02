#!/usr/bin/env python3
"""Optional file-backed ESP32 observation, never an RF or vulnerability oracle.

The user must configure a Windows ESP-IDF monitor to append its serial output to
an accessible file (e.g. a VirtualBox shared folder). Process only bytes ADDED
since the individual case started; never treat a stale earlier connection as
current evidence. Host MAC must match; no event means UNVERIFIED, not PASS.
"""
from __future__ import annotations
from pathlib import Path
from scripts.run_stage338_integrated import parse_esp32_event_line, IntegrationError

MAX_NEW_BYTES = 2_000_000
_ORDER = {'application_connected':0,'application_auth_event':1,
          'application_disconnected':2,'controller_cleanup_only':3}


def beginning(path):
    path=Path(path).expanduser().resolve()
    if not path.is_file():
        raise ValueError('ESP32 shared serial-monitor file not found; no live campaign')
    return path.stat().st_size


def observations_since(path, offset):
    path=Path(path).expanduser().resolve()
    if type(offset) is not int or offset<0 or not path.is_file():
        raise ValueError('Invalid device-log file or starting offset')
    size=path.stat().st_size
    if size < offset:
        raise ValueError('ESP32 log was replaced/truncated during the case: cannot correlate')
    if size-offset > MAX_NEW_BYTES:
        raise ValueError('ESP32 log delta exceeds safe per-case limit: cannot correlate')
    with path.open('rb') as f:
        f.seek(offset)
        appended=f.read(size-offset)
    rows=[]
    for line in appended.decode('utf-8',errors='replace').splitlines():
        try:
            parsed=parse_esp32_event_line(line)
        except IntegrationError:
            continue
        parsed['device_log_verified_by']='append_only_external_serial_file_operator_configured'
        parsed['source_log_path']=str(path)
        parsed['log_offset_before_case']=offset
        parsed['log_size_at_review']=size
        rows.append(parsed)
    return rows


def matching_event(path, offset, host_mac):
    if not isinstance(host_mac,str) or len(host_mac)!=17:
        raise ValueError('No host central address available for independent correlation')
    found=[x for x in observations_since(path,offset)
           if x['device_observed_central_address']==host_mac.lower()]
    if not found:
        return None
    # Connected event is stronger than cleanup; do not infer authentication.
    return min(found,key=lambda x:_ORDER.get(x['event_kind'],99))
