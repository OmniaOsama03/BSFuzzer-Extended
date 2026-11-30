# Integration 03 — LE Secure Connections Passkey Entry (in-progress hardware feature)

This commit integrates the **previously developed** Passkey Entry work from the
separate BSFuzzer-Agentic folder. It is a genuine integration commit made now,
not a reconstruction of the original development timeline.

## Scope

- `Bluetooth_SUL.py`: optional Passkey Entry 20-round pairing setup; Stage 2 BLE
  auto-discovery and address-refresh logic preserved.
- `BLE_SMP.py`, `key.py`: responder confirm capture, 20-round verification data,
  passkey-bit helpers and DHKey Check calculations.
- `SemFuzz.py`: Passkey Entry base path with 20 Confirm/Random pairs; mutation
  step and pairing type included in output records for later validation.
- `ble_fuzzing.py`, ESP32 `config.py`: env opt-in. Default Just Works and packet
  layer settings remain **unchanged**. Fuzz resume defaults to 99 for older
  workflows, 0 for Passkey Entry; can override using `BSFUZZ_RESUME_FROM`.
- `tests/pairing/`: synthetic cryptographic and path regression tests.

## Offline tests

From repo root in the `BSFuzz_env` environment, run:

```bash
python -m pytest tests/pairing -q
python -m unittest discover -s tests/portability -v
python -m unittest discover -s tests/discovery -v
python -m unittest discover -s tests/pairing -p 'test_integration_smoke.py' -v
python scripts/check_ble_discovery.py --check-imports
```

One official-spec cryptographic known-answer test is intentionally skipped in
`test_sc_passkey.py`. Passing synthetic tests is not a substitute for hardware.

## Configuration and hardware

Previous Just Works mode remains default (`BSFUZZ_PAIRING_TYPE=sc`). To select
this implementation for hardware testing:

```bash
conda activate BSFuzz_env
export BSFUZZ_PORT=/dev/ttyACM0
export BSFUZZ_AUTO_DISCOVER=1
export BSFUZZ_TARGET_NAME=ESP_BLE_SECURITY
export BSFUZZ_PAIRING_TYPE=sc_passkey
# packet_layer automatically becomes 6 when sc_passkey is selected
```

The ESP32 must be flashed with a DisplayOnly / SC+MITM configuration, show the
passkey in its own serial monitor, and be advertising. **Do not immediately run
an unattended full fuzzing campaign**: this path prompts for the passkey at
connection setup and may repeat per case. First check one controlled pairing.
Hardware monitor logs, not local Python output alone, determine pairing success.

## Known limitations — do not call the integration fully verified

On the physical ESP32, we previously verified **20/20 matching peer
confirmations**, a matching responder f6 DHKey Check, and decoded LL encryption
handshake messages with additional standalone diagnostics. The ESP32 subsequently
reported pairing failure and no new bonded device. The original `pre_sc_passkey()`
does not complete the full encrypted Phase 3 key distribution. The current code
may continue after a missing public key, incomplete round, or mismatched confirm.
**These are remaining implementation tasks, not successful-bonding results.**

Do not commit raw pairing PCAPs, full diagnostic logs with secret key data, API
keys, generated outputs, or local credentials. Keep them separately for analysis.

## Next

After this integration commit, do **not** mark hardware Passkey Entry complete.
Fix protocol prerequisites, strict round progression, and full pairing/bonding
in a separately tested follow-up change while preserving intentional fuzzing
mutation behavior. Later integrate Oracle and RuleProposal as distinct commits.
