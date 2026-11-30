# Integration 02 — Optional BLE device discovery

**Purpose:** Handle the ESP32's rotating private advertising address without copying the address from a phone or a different test script.

## What this commit changes

- Adds `srcs/Send_Packet/AutoDiscovery.py` to scan for the exact `ESP_BLE_SECURITY` local name, including a name supplied in a SCAN_RSP, using the already-open nRF52 dongle.
- Adds `BSFUZZ_*` discovery settings to ESP32 configuration.
- Adds initial discovery in `srcs/ble_fuzzing.py`, and optional periodic refresh before a new SUL connection attempt.
- Corrects two outdated package imports in `Bluetooth_SUL.py` needed by the integration.
- Adds hardware-free unit tests for advertisements, rotated addresses, timeouts, and wiring.

## Deliberately unchanged

- Original pairing type `sc` and packet layer `1` (Passkey Entry is **Integration 03**).
- Original fuzz mutation logic, validation, LLM provider, and outputs.
- No changes to the ESP32 firmware.

## Run offline tests

```bash
python -m unittest discover -s tests/portability -v
python -m unittest discover -s tests/discovery -v
```

## Try on your own ESP32 (after committing)

The feature is disabled by default to protect other BLE targets. For your ESP32:

```bash
export BSFUZZ_AUTO_DISCOVER=1
export BSFUZZ_TARGET_NAME=ESP_BLE_SECURITY
export BSFUZZ_PORT=/dev/ttyACM0
python -u scripts/check_ble_discovery.py
```

No API key required. Connect the dongle to Ubuntu and power the ESP32 from Windows; make sure nRF Connect on your phone is disconnected. Expected output includes `Identified ESP_BLE_SECURITY: ... (TxAdd=1)`. Discovery does not mean the full fuzzing workflow or pairing was tested.

After checking, execute normal BSFuzzer with the above environment variables when ready for an end-to-end regression test.

**Security note:** Matching an advertised BLE name is not a proof of device identity. Use only against your own test hardware in a controlled environment.

## Standalone import compatibility (Stage 2 correction)

The upstream code imports `BSFuzz.*` even when the checkout folder is called
`BSFuzzer-Extended`. The small `BSFuzz/__init__.py` compatibility package
points those imports at the actual repository root. The discovery script also
prepends `libs/` and `libs/boofuzz/` to use the bundled dependencies.
The main `srcs/ble_fuzzing.py` already prepends the repository root and
these vendor-library paths, so it requires no additional entrypoint changes.

Before connecting hardware, test the direct script's import resolution:

```bash
python scripts/check_ble_discovery.py --check-bootstrap  # stdlib only
python scripts/check_ble_discovery.py --check-imports    # full dependency import; no dongle
```

Then run the real one-shot scan as shown above.
