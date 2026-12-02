"""Opt-in noninteractive passkey for the owned, fixed-passkey ESP32 test target.

Never use this for a target that changes/displays a random passkey. No guessing,
file-backed secrets, fallback-to-123456 or reading the terminal in unattended
mode. It is a controlled development fixture, not a generic Passkey solution.
"""
from __future__ import annotations
import os
import re

KEY = 'BSFUZZ_STAGE339_FIXED_PASSKEY'


def provider_from_environment(environ=None):
    env=os.environ if environ is None else environ
    enabled=env.get('BSFUZZ_STAGE339_UNATTENDED') == '1'
    has_value=KEY in env
    if not enabled:
        if has_value or 'BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED' in env:
            raise ValueError('Unattended passkey variables present without explicit unattended opt-in')
        return None
    if env.get('BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED') != '1':
        raise ValueError('Explicit target firmware fixed-passkey confirmation required')
    if env.get('BSFUZZ_TARGET_NAME') != 'ESP_BLE_SECURITY':
        raise ValueError('Noninteractive fixture restricted to ESP_BLE_SECURITY')
    value=env.get(KEY,'')
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{6}',value):
        raise ValueError('Exact six-digit passkey must be supplied; never assume or repair')
    # Do not print, persist, or return the value before the SM needs it.
    return lambda: value
