"""One-shot ESP32 discovery smoke test (no LLM, no fuzzing, no connection)."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Match the import search paths already used by srcs/ble_fuzzing.py.
# The BSFuzz compatibility package lives at ROOT/BSFuzz/__init__.py.
for directory in (ROOT, ROOT / "libs", ROOT / "libs" / "boofuzz"):
    sys.path.insert(0, str(directory))

# Offline bootstrap check: no BLE dongle, ESP32, cloud API, or third-party
# dependencies are needed. This guards against the original BSFuzz import bug.
if __name__ == "__main__" and "--check-bootstrap" in sys.argv:
    from importlib.util import find_spec
    for module in ("BSFuzz.libs.driver.NRF52_dongle",
                   "BSFuzz.srcs.Config_File.Esp32.config",
                   "BSFuzz.srcs.Send_Packet.AutoDiscovery"):
        if find_spec(module) is None:
            raise SystemExit(f"IMPORT BOOTSTRAP FAILED: {module} cannot be resolved")
    print("IMPORT BOOTSTRAP PASS: BSFuzz imports resolve to this checkout.")
    raise SystemExit(0)

from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
from BSFuzz.srcs.Config_File.Esp32 import config
from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target


def main():
    cfg=config.device
    driver=NRF52Dongle(port_name=cfg['port_name'], baudrate=115200)
    try:
        address, rat=discover_target(
            driver, target_name=cfg['target_name'],
            previous_address=cfg['advertiser_address'], previous_rat=cfg['rat'],
            iat=cfg['iat'], service_uuid=cfg['target_service_uuid16'],
            timeout=cfg['discovery_timeout'])
        print(f'DISCOVERY PASS: address={address} rat={rat}',flush=True)
    finally:
        driver.close()


if __name__ == "__main__":
    if "--check-imports" in sys.argv:
        print("IMPORTS PASS: discovery dependencies imported without opening the dongle.")
    else:
        main()
