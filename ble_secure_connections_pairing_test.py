#!/usr/bin/env python3
"""Experimental LE Secure Connections / Just Works pairing test with Access Address encoding fix.

Run from the BSFuzzer-Extended repository root, with BSFuzz_env active.
Uses the repository's Nordic serial driver and Bluetooth cryptographic helpers.
No fuzzing is performed. The ESP32 and nRF52840 must belong to the operator.

This is a best-effort research integration test, not a validated reference BLE stack.
Do not treat sending a packet as proof of accepted pairing; check ESP32 monitor.
"""

import os
import sys
import time
import io
import contextlib
from pathlib import Path
from collections import Counter

ROOT = Path.cwd()
if not (ROOT / "libs" / "driver" / "NRF52_dongle.py").exists():
    raise SystemExit("Run this from the root of your BSFuzzer-Extended clone.")
sys.path.insert(0, str(ROOT / "libs"))

from Crypto.PublicKey import ECC
from scapy.compat import raw
from scapy.layers.bluetooth4LE import (
    BTLE, BTLE_ADV, BTLE_ADV_IND, BTLE_ADV_SCAN_IND, BTLE_SCAN_RSP, BTLE_CONNECT_REQ, BTLE_DATA, BTLE_CTRL,
    LL_ENC_REQ, LL_ENC_RSP, LL_START_ENC_REQ, LL_START_ENC_RSP,
    LL_VERSION_IND, LL_LENGTH_REQ, LL_LENGTH_RSP, LL_TERMINATE_IND,
)
from scapy.layers.bluetooth import (
    L2CAP_Hdr, SM_Hdr, SM_Pairing_Request, SM_Pairing_Response,
    SM_Public_Key, SM_Confirm, SM_Random, SM_DHKey_Check, SM_Failed,
)
from libs.driver.NRF52_dongle import NRF52Dongle
from srcs.Send_Packet.BLE_ADV import BLE_ADV
from srcs.Config_File.Esp32.config import device
from ble_decrypter.utils.kdf import bt_crypto_f4, bt_crypto_f5, bt_crypto_f6
from ble_decrypter.utils.ll_enc import LL_ENC

TARGET_NAME = "ESP_BLE_SECURITY"
# The ESP32 example advertises the Heart Rate service (0x180D).
# This is only a scanning hint: connect ONLY after verifying the device name.
EXPECTED_SERVICE = 0x180D
LAST_KNOWN_ADDRESS = device["advertiser_address"].lower()
PORT = device.get("port_name", "/dev/ttyACM0")
MASTER = "c2:91:7b:34:8a:15"  # The same working initiator address used previously.
# The repository's bundled Scapy encodes CONNECT_REQ.AA with XIntField (big endian),
# while BTLE.access_addr uses XLEIntField (little endian). Therefore the SAME
# four on-air bytes need different integer representations for these two fields.
CONNECT_REQ_AA = 0x9A328370
DATA_AA = int.from_bytes(CONNECT_REQ_AA.to_bytes(4, "big"), "little")
assert CONNECT_REQ_AA.to_bytes(4, "big") == DATA_AA.to_bytes(4, "little")
AUTH = 0x09              # Bonding + LE Secure Connections; no MITM (Just Works).
IOCAP = 0x03             # NoInputNoOutput.


def shown(pkt):
    """Avoid logging secrets, especially private keys/LTK."""
    return pkt.summary()



def advertising_fields(pkt):
    """Extract name and 16-bit service UUIDs from the ADV/SCAN_RSP AD structures.

    Parse the raw AD TLVs rather than depending on Scapy's EIR layer naming,
    which varies between the bundled Scapy and newer PyPI installations.
    """
    layer = next((cls for cls in (BTLE_ADV_IND, BTLE_ADV_SCAN_IND, BTLE_SCAN_RSP)
                  if pkt.haslayer(cls)), None)
    if layer is None:
        return None, set()

    payload = raw(pkt[layer])[6:]  # Skip 6-byte AdvA address.
    name = None
    services = set()
    offset = 0
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            break
        end = offset + 1 + length
        if end > len(payload):
            break  # Malformed/truncated AD field; don't infer identity.
        ad_type = payload[offset + 1]
        value = payload[offset + 2:end]
        if ad_type in (0x08, 0x09):  # Shortened / Complete Local Name.
            name = value.decode("utf-8", errors="replace").rstrip("\x00")
        elif ad_type in (0x02, 0x03):  # 16-bit Service Class UUID lists.
            for i in range(0, len(value) - 1, 2):
                services.add(int.from_bytes(value[i:i + 2], "little"))
        offset = end
    return name, services


def discover_esp32(dongle, timeout=25):
    """Discover current advertiser address and TxAdd, handling RPA rotation.

    The firmware's packet stream provides advertisements after scan requests.
    An initial request to the last-known address wakes the receive path; if
    that address has rotated, we learn the new address from advertisements
    containing the ESP32's Heart Rate service and request its scan response
    to confirm the advertised name. No connection is attempted until the name
    matches. This is a *lab discovery heuristic*, not authenticated identity.
    """
    print(f"Discovering {TARGET_NAME} (up to {timeout}s)...")
    print("Configured address is only a starting hint:", LAST_KNOWN_ADDRESS)

    bootstrap = BLE_ADV(LAST_KNOWN_ADDRESS, MASTER,
                        iat=int(device.get("iat", 1)), rat=int(device.get("rat", 1)))
    dongle.send(bootstrap.SCAN_REQ(), print_tx=False)

    last_scan = {}
    seen_candidate = set()
    end = time.monotonic() + timeout

    while time.monotonic() < end:
        buf = dongle.raw_receive()
        if not buf:
            continue
        try:
            pkt = BTLE(bytes(buf))
        except Exception:
            continue
        if not pkt.haslayer(BTLE_ADV):
            continue

        layer = next((cls for cls in (BTLE_ADV_IND, BTLE_ADV_SCAN_IND,
                                     BTLE_SCAN_RSP) if pkt.haslayer(cls)), None)
        if layer is None:
            continue
        address = str(pkt[layer].AdvA).lower()
        address_type = int(pkt[BTLE_ADV].TxAdd)
        name, service_uuids = advertising_fields(pkt)

        # Trust the *current over-the-air* address, not the stale saved one.
        if name == TARGET_NAME:
            print(f"Identified {TARGET_NAME}: {address} (TxAdd={address_type})")
            return address, address_type

        # The name may be carried in SCAN_RSP, not ADV_IND. Request it for
        # a connectable advertiser offering the service used by this DUT.
        if pkt.haslayer(BTLE_ADV_IND) and EXPECTED_SERVICE in service_uuids:
            if address not in seen_candidate:
                print("Candidate advertising Heart Rate service:", address)
                seen_candidate.add(address)
            now = time.monotonic()
            if now - last_scan.get(address, float("-inf")) >= 0.7:
                scan = BLE_ADV(address, MASTER, iat=int(device.get("iat", 1)),
                               rat=address_type)
                dongle.send(scan.SCAN_REQ(), print_tx=False)
                last_scan[address] = now

    raise TimeoutError(
        f"Could not identify {TARGET_NAME} from advertising/scan-response name. "
        "Verify ESP32 is advertising and phone is disconnected. "
        "No BLE connection or pairing was attempted."
    )


class Connection:
    def __init__(self, dongle):
        self.dongle = dongle
        self.fragments = bytearray()
        self.expect = 0
        self.encrypted = False
        self.ll_enc = None

    def send(self, pkt, stage=""):
        print("TX", stage, shown(pkt))
        self.dongle.send(pkt, print_tx=False)

    def receive(self, seconds=10):
        """Yield complete packets; reassemble fragmented incoming L2CAP SDUs."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            buf = self.dongle.raw_receive()
            if not buf:
                continue
            try:
                pkt = BTLE(bytes(buf))
            except Exception as exc:
                print("RX decode error:", exc)
                continue
            if pkt.haslayer(BTLE_DATA) and int(pkt.access_addr) != DATA_AA:
                continue
            if self.encrypted and pkt.haslayer(BTLE_DATA):
                try:
                    decrypted = self.ll_enc.ll_decrypted(raw(pkt))
                    if decrypted is None:
                        continue
                    pkt = BTLE(decrypted)
                except Exception as exc:
                    print("RX decrypt error:", exc)
                    continue
            if pkt.haslayer(BTLE_DATA):
                data_header = pkt[BTLE_DATA]
                llid = int(data_header.LLID)
                payload = raw(data_header.payload)
                if llid == 2 and len(payload) >= 4:
                    expected = 4 + int.from_bytes(payload[:2], "little")
                    if len(payload) < expected:
                        self.expect = expected
                        self.fragments = bytearray(payload)
                        continue
                elif llid == 1 and self.fragments:
                    self.fragments.extend(payload)
                    if len(self.fragments) < self.expect:
                        continue
                    payload = bytes(self.fragments[: self.expect])
                    self.fragments = bytearray()
                    self.expect = 0
                    # Rebuild a decodable BTLE packet with one logical L2CAP SDU.
                    pkt = BTLE(raw(BTLE(access_addr=DATA_AA) / BTLE_DATA(LLID=2) / payload))
            # Avoid flooding the terminal with firmware-generated empty link PDUs.
            if not (pkt.haslayer(BTLE_DATA) and int(pkt[BTLE_DATA].len) == 0):
                print("RX", shown(pkt))
            yield pkt

    def until(self, *layers, timeout=10):
        for pkt in self.receive(timeout):
            if pkt.haslayer(SM_Failed):
                raise RuntimeError(f"ESP32 rejected SMP: {pkt[SM_Failed].summary()}")
            if pkt.haslayer(LL_TERMINATE_IND):
                raise RuntimeError("ESP32 terminated the BLE connection.")
            if any(pkt.haslayer(layer) for layer in layers):
                return pkt
        raise TimeoutError("No expected response before deadline")

    def smp(self, layer):
        pkt = BTLE(access_addr=DATA_AA) / BTLE_DATA(LLID=2) / L2CAP_Hdr() / SM_Hdr() / layer
        self.send(pkt, "SMP")

    def send_encrypted(self, pkt):
        assert self.ll_enc is not None
        encrypted = self.ll_enc.ll_encrypted(raw(pkt))
        self.dongle.raw_send(encrypted)
        print("TX [encrypted]", shown(pkt))


def initiate_after_scan_response(link, adv, target, rat, tries=2):
    """Instrument the existing connection attempt, without altering its over-air parameters.

    In this firmware driver, send() means a serial write, NOT a verified radio TX.
    Enabling the optional firmware TX reporting lets us distinguish these cases.
    """
    dongle = link.dongle
    dongle.set_log_tx(1)
    try:
        for attempt in range(1, tries + 1):
            print(f"\nConnection attempt {attempt}/{tries}: SCAN_REQ -> SCAN_RSP -> CONNECT_REQ")
            dongle.send(adv.SCAN_REQ(), print_tx=False)
            deadline = time.monotonic() + 8
            matching_response = None
            while time.monotonic() < deadline:
                data = dongle.raw_receive()
                if not data:
                    continue
                try:
                    pkt = BTLE(bytes(data))
                except Exception:
                    continue
                if (pkt.haslayer(BTLE_SCAN_RSP) and
                        str(pkt[BTLE_SCAN_RSP].AdvA).lower() == target):
                    matching_response = pkt
                    break
            if matching_response is None:
                print("No matching SCAN_RSP; no CONNECT_REQ sent this attempt.")
                continue

            adv.rat = int(matching_response[BTLE_ADV].TxAdd)
            print(f"Matching SCAN_RSP from {target} (TxAdd={adv.rat})")
            conn = adv.CONNECT_REQ()
            conn[BTLE_CONNECT_REQ].AA = CONNECT_REQ_AA
            conn[BTLE_CONNECT_REQ].win_size = 2
            conn[BTLE_CONNECT_REQ].win_offset = 1
            # Fail fast if a Scapy version changes either field's wire encoding.
            connect_aa_bytes = raw(conn[BTLE_CONNECT_REQ])[12:16]
            data_aa_bytes = raw(BTLE(access_addr=DATA_AA))[:4]
            if connect_aa_bytes != data_aa_bytes:
                raise RuntimeError("Scapy mismatch: CONNECT_REQ and BTLE data would use different on-air AA bytes")
            print(f"AA wire bytes: {connect_aa_bytes.hex()} "
                  f"(CONNECT_REQ field=0x{CONNECT_REQ_AA:08x}; "
                  f"parsed BTLE.access_addr=0x{DATA_AA:08x})")
            # Discard prior firmware TX report (e.g., from SCAN_REQ).
            dongle.get_tx_packet()
            link.send(conn, "connect [host serial write]")

            # TX logging is optional and depends on the dongle firmware.
            # Its absence DOES NOT establish whether RF TX occurred.
            tx_reports = 0
            tx_connect_seen = False
            target_advs = 0
            other_advs = 0
            other_data = 0
            tx_aa = Counter()
            rx_aa = Counter()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                data = dongle.raw_receive()
                tx_bytes = dongle.get_tx_packet()
                if tx_bytes:
                    tx_reports += 1
                    try:
                        txpkt = BTLE(bytes(tx_bytes))
                        if txpkt.haslayer(BTLE_CONNECT_REQ):
                            tx_connect_seen = True
                            print("FIRMWARE TX REPORT: CONNECT_REQ", str(txpkt[BTLE_CONNECT_REQ].AdvA).lower())
                        elif txpkt.haslayer(BTLE_DATA):
                            tx_aa[int(txpkt.access_addr)] += 1
                            if sum(tx_aa.values()) <= 3:
                                print(f"TX-report sample: AA=0x{int(txpkt.access_addr):08x}, LLID={txpkt[BTLE_DATA].LLID}, length={txpkt[BTLE_DATA].len}")
                        elif tx_reports <= 3:
                            print("FIRMWARE TX REPORT:", txpkt.summary())
                    except Exception:
                        if tx_reports <= 3:
                            print("FIRMWARE TX REPORT: undecodable packet (len=%d)" % len(tx_bytes))
                if not data:
                    continue
                try:
                    pkt = BTLE(bytes(data))
                except Exception:
                    continue
                if pkt.haslayer(BTLE_DATA):
                    rx_aa[int(pkt.access_addr)] += 1
                    if sum(rx_aa.values()) <= 3:
                        print(f"RX sample: AA=0x{int(pkt.access_addr):08x}, LLID={pkt[BTLE_DATA].LLID}, length={pkt[BTLE_DATA].len}")
                    if int(pkt.access_addr) == DATA_AA:
                        print("RX", shown(pkt))
                        print("CONFIRMED: received data PDU with our access address.")
                        return True
                    other_data += 1
                elif pkt.haslayer(BTLE_ADV):
                    layer = next((cls for cls in (BTLE_ADV_IND, BTLE_ADV_SCAN_IND, BTLE_SCAN_RSP)
                                  if pkt.haslayer(cls)), None)
                    if layer is not None and str(pkt[layer].AdvA).lower() == target:
                        target_advs += 1
                    else:
                        other_advs += 1
            print("DIAGNOSTICS: firmware TX reports=%d; CONNECT_REQ reported=%s" %
                  (tx_reports, tx_connect_seen))
            print("DIAGNOSTICS: TX data Access Addresses:",
                  ", ".join(f"0x{aa:08x}: {n}" for aa, n in tx_aa.most_common(5)) or "none")
            print("DIAGNOSTICS: RX data Access Addresses:",
                  ", ".join(f"0x{aa:08x}: {n}" for aa, n in rx_aa.most_common(5)) or "none")
            print("DIAGNOSTICS: continuing target advertisements=%d; other advertisements=%d; other-link data=%d" %
                  (target_advs, other_advs, other_data))
            if not tx_reports:
                print("NOTE: No firmware TX reports; this might mean logging is unsupported by the flashed firmware.")
            print("No matching data PDU after this attempt.")
        return False
    finally:
        dongle.set_log_tx(0)


def main():
    if device["rat"] != 1:
        print("Note: target is currently configured with rat != 1. Using observed scan address type.")
    dongle = NRF52Dongle(port_name=PORT, baudrate=115200)
    link = Connection(dongle)
    connected = False
    stage = "advertisement discovery"
    try:
        target_address, target_rat = discover_esp32(dongle)
        adv = BLE_ADV(target_address, MASTER, iat=int(device.get("iat", 1)), rat=target_rat)
        print("Using current address:", target_address, "rat:", target_rat, "port:", PORT)
        print("FIX: Different Scapy integer endianness for CONNECT_REQ.AA and BTLE.access_addr.")

        stage = "BLE connection"
        # Match the known-good standalone test's SCAN_REQ / SCAN_RSP /
        # CONNECT_REQ sequence to isolate whether the new triggering strategy
        # is responsible for the present failure. This is an empirical test,
        # not proof that all over-the-air timing requirements are met.
        connected = initiate_after_scan_response(link, adv, target_address, target_rat)
        if not connected:
            raise TimeoutError("No BLE data PDU for our access address after two "
                               "SCAN_RSP-triggered connection attempts (see diagnostic counters above)")
        print("BLE link established")

        # Negotiate link-layer data length for 65-byte public-key SMP PDU.
        stage = "data-length negotiation"
        link.send(BTLE(access_addr=DATA_AA) / BTLE_DATA() / BTLE_CTRL() /
                  LL_LENGTH_REQ(max_tx_bytes=251, max_rx_bytes=251), "LL_LENGTH_REQ")
        try:
            link.until(LL_LENGTH_RSP, timeout=4)
        except TimeoutError:
            print("No LL_LENGTH_RSP observed; proceeding to try SMP anyway.")

        stage = "SMP pairing request"
        preq = SM_Pairing_Request(iocap=IOCAP, oob=0, authentication=AUTH,
                                  max_key_size=16, initiator_key_distribution=0x00,
                                  responder_key_distribution=0x00)
        link.smp(preq)
        rsp = link.until(SM_Pairing_Response, timeout=10)[SM_Pairing_Response]
        if not (int(rsp.authentication) & 0x08):
            raise RuntimeError("ESP32 did not accept LE Secure Connections.")
        print("SC pairing response accepted; continuing automatically.")

        stage = "ECDH public-key exchange"
        my_key = ECC.generate(curve="P-256")
        my_x = int(my_key.pointQ.x).to_bytes(32, "big")
        my_y = int(my_key.pointQ.y).to_bytes(32, "big")
        link.smp(SM_Public_Key(key_x=my_x[::-1], key_y=my_y[::-1]))
        # Public Key and Confirm can arrive almost back to back.
        peer_key = link.until(SM_Public_Key, timeout=12)[SM_Public_Key]
        peer_x_le = bytes(peer_key.key_x)
        peer_y_le = bytes(peer_key.key_y)
        peer = ECC.construct(curve="P-256", point_x=int.from_bytes(peer_x_le, "little"),
                             point_y=int.from_bytes(peer_y_le, "little"))
        shared_point = my_key.d * peer.pointQ
        dhkey = int(shared_point.x).to_bytes(32, "big")
        print("ECDH shared secret computed (not printed).")

        stage = "SC confirm/random exchange"
        confirm = link.until(SM_Confirm, timeout=10)[SM_Confirm]
        my_rand = os.urandom(16)
        link.smp(SM_Random(random=my_rand))
        peer_rand = bytes(link.until(SM_Random, timeout=10)[SM_Random].random)
        calc_confirm = bt_crypto_f4(peer_x_le[::-1], my_x, peer_rand[::-1], b"\x00")
        if bytes(confirm.confirm) != calc_confirm[::-1]:
            raise RuntimeError("Peer confirm validation failed; refusing to proceed to DHKey check.")
        print("Peer confirm verified.")

        stage = "DHKey checks"
        a1 = bytes([1]) + bytes.fromhex(MASTER.replace(":", ""))
        a2 = bytes([adv.rat]) + bytes.fromhex(target_address.replace(":", ""))
        n1, n2 = my_rand[::-1], peer_rand[::-1]
        mackey, ltk = bt_crypto_f5(dhkey, n1, n2, a1, a2)
        iocap_a = bytes([AUTH, 0, IOCAP])
        iocap_b = bytes([int(rsp.authentication), int(rsp.oob), int(rsp.iocap)])
        r = bytes(16)  # Zero r for Just Works.
        mine = bt_crypto_f6(mackey, n1, n2, r, iocap_a, a1, a2)
        theirs = bt_crypto_f6(mackey, n2, n1, r, iocap_b, a2, a1)
        link.smp(SM_DHKey_Check(dhkey_check=mine[::-1]))
        peer_check = bytes(link.until(SM_DHKey_Check, timeout=10)[SM_DHKey_Check].dhkey_check)
        if peer_check != theirs[::-1]:
            raise RuntimeError("Peer DHKey check did not verify; not starting encryption.")
        print("Both DHKey checks verified.")

        stage = "link-layer encryption"
        enc = LL_ENC(access_address=DATA_AA, role=1)
        enc.set_ltk(ltk)
        enc.set_lesc(True)
        skdm, ivm = os.urandom(8), os.urandom(4)
        enc.set_skdm(skdm)
        enc.set_ivm(ivm)
        link.send(BTLE(access_addr=DATA_AA) / BTLE_DATA() / BTLE_CTRL() /
                  LL_ENC_REQ(rand=0, ediv=0,
                             skdm=int.from_bytes(skdm, "little"),
                             ivm=int.from_bytes(ivm, "little")), "LL_ENC_REQ")
        enc_rsp = link.until(LL_ENC_RSP, timeout=10)[LL_ENC_RSP]
        enc.set_skds(int(enc_rsp.skds).to_bytes(8, "little"))
        enc.set_ivs(int(enc_rsp.ivs).to_bytes(4, "little"))
        enc.generate_skd()
        enc.generate_iv()
        # The repository helper prints the LTK and session key; suppress those secrets.
        with contextlib.redirect_stdout(io.StringIO()):
            enc.calculate_sk()
        link.ll_enc = enc
        link.until(LL_START_ENC_REQ, timeout=10)
        enc.set_conn_master_packet_counter(0)
        enc.set_conn_slave_packet_counter(0)
        enc.ll_encryption = True
        link.send_encrypted(BTLE(access_addr=DATA_AA) / BTLE_DATA() / BTLE_CTRL() / LL_START_ENC_RSP())
        link.encrypted = True
        link.until(LL_START_ENC_RSP, timeout=10)
        print("SUCCESS: LE Secure Connections encryption handshake completed!")
        print("Checking for post-encryption messages (and allowing the DUT to finish pairing)...")
        for _ in link.receive(3):
            pass
        print("Check ESP32 COM13 monitor for a NEW 'Pairing successfully' message for", MASTER)
        print("The ESP32 log, not this script alone, determines whether pairing completed.")

    except Exception as exc:
        print(f"PAIRING ATTEMPT STOPPED during {stage}: {type(exc).__name__}: {exc}")
        print("No complete pairing success is claimed. See ESP32 monitor for corresponding logs.")
    finally:
        if connected:
            try:
                termination = BTLE(access_addr=DATA_AA) / BTLE_DATA() / BTLE_CTRL() / LL_TERMINATE_IND(code=0x13)
                if link.encrypted:
                    link.send_encrypted(termination)
                else:
                    link.send(termination, "terminate")
            except Exception:
                pass
        dongle.close()


if __name__ == "__main__":
    main()
