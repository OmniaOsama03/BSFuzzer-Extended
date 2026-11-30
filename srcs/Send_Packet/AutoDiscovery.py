"""Name-based BLE advertiser discovery using the already-open BSFuzzer dongle.

This handles rotating *advertising* addresses at startup and optional refreshes
between test iterations. A matching name is not cryptographic authentication.
The ESP32 example used here advertises the Heart Rate service UUID 0x180D.
"""
from __future__ import annotations

import os
import time


def parse_ad_data(data: bytes) -> tuple[str | None, set[int]]:
    """Read BLE Advertising Data structures (length, type, value).

    Handles Complete/Short Local Name (AD types 0x09/0x08) and lists of 16-bit
    service UUIDs (0x02/0x03). Malformed trailing data is ignored safely.
    """
    name = None
    services = set()
    pos = 0
    while pos < len(data):
        size = data[pos]
        if size == 0:
            break
        end = pos + size + 1
        if end > len(data):
            break
        ad_type = data[pos + 1]
        payload = data[pos + 2:end]
        if ad_type in (0x08, 0x09):
            name = payload.decode("utf-8", "replace").rstrip("\x00")
        elif ad_type in (0x02, 0x03):
            for j in range(0, len(payload) - 1, 2):
                services.add(int.from_bytes(payload[j:j+2], "little"))
        pos = end
    return name, services


def _scan_address(iat: int) -> str:
    # A random static initiator address is appropriate when TxAdd=1.
    if iat != 1:
        raise ValueError("Auto-discovery requires iat=1 (random initiator address) with the shipped ESP32 config")
    b = bytearray(os.urandom(6))
    b[0] = (b[0] & 0x3f) | 0xc0
    return ":".join(f"{v:02x}" for v in b)


def discover_target(driver, target_name: str, previous_address: str,
                    previous_rat: int, iat: int = 1,
                    service_uuid: int = 0x180D, timeout: float = 25.0) -> tuple[str, int]:
    """Return current (advertising address, TxAdd) or raise TimeoutError.

    Uses the existing NRF52Dongle object; DOES NOT open the USB port twice and
    DOES NOT initiate a BLE connection. Only matches name in real ADV/SCAN_RSP.
    A previous address is used solely to seed packet reception, not as identity.
    """
    from scapy.compat import raw
    from scapy.layers.bluetooth4LE import (
        BTLE, BTLE_ADV, BTLE_ADV_IND, BTLE_ADV_SCAN_IND, BTLE_SCAN_RSP
    )
    from BSFuzz.srcs.Send_Packet.BLE_ADV import BLE_ADV

    if not target_name:
        raise ValueError("BSFUZZ_TARGET_NAME cannot be empty when auto-discovery is enabled")

    print(f"Discovering {target_name!r} (up to {timeout:g}s)...", flush=True)
    initiator = _scan_address(iat)
    seed = BLE_ADV(previous_address, initiator, iat=iat, rat=int(previous_rat))
    driver.send(seed.SCAN_REQ(), print_tx=False)
    last_scan: dict[str, float] = {}
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        data = driver.raw_receive()
        if not data:
            continue
        try:
            pkt = BTLE(bytes(data))
            layer = next((cls for cls in (BTLE_ADV_IND, BTLE_ADV_SCAN_IND, BTLE_SCAN_RSP)
                          if pkt.haslayer(cls)), None)
            if layer is None:
                continue
            address = str(pkt[layer].AdvA).lower()
            rat = int(pkt[BTLE_ADV].TxAdd)
            # The first 6 payload bytes are the on-air advertiser address.
            name, services = parse_ad_data(raw(pkt[layer])[6:])
        except (ValueError, IndexError, TypeError, AttributeError):
            continue

        if name == target_name:
            print(f"Identified {target_name}: {address} (TxAdd={rat})", flush=True)
            return address, rat

        # The ESP32's name may be in SCAN_RSP instead of ADV_IND.
        # Only solicit a scan response from connectable advertising packets
        # that advertise the expected service, with a per-address cooldown.
        if pkt.haslayer(BTLE_ADV_IND) and service_uuid in services:
            now = time.monotonic()
            if now - last_scan.get(address, float('-inf')) >= 0.8:
                candidate = BLE_ADV(address, initiator, iat=iat, rat=rat)
                driver.send(candidate.SCAN_REQ(), print_tx=False)
                last_scan[address] = now

    raise TimeoutError(
        f"Could not discover {target_name!r} within {timeout:g}s. "
        "Check that the ESP32 is advertising and the phone is disconnected. "
        "No connection or fuzzing was attempted."
    )
