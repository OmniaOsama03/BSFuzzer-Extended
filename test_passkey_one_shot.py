#!/usr/bin/env python3
"""Hardware LE Secure Connections Passkey Entry full-pairing diagnostic, revision 4.1.

One UNMUTATED pairing attempt using BSFuzzer-Agentic cryptographic code.
Verifies all 20 f4 confirms, independently computes responder's f6 DHKey
Check, then tries to continue into the LL encryption handshake using the
repository's existing LL_ENC machinery. Does NOT claim authenticated bonding
without a successful ESP32 monitor event. Does NOT call SUL.post() immediately
following the DHKey Check (the v1 script's premature termination).

Run from the project root:
    python -u test_passkey_full_pairing_v4_1.py --key-distribution full

Revision 4.1 adds clean early Pairing Response/Public Key guards, and fixes
the missing traceback import. It otherwise retains v4 behavior.

Revision 4 attempts the negotiated Phase 3 distribution after the original
Passkey Entry handshake and LL encryption. It waits for the responder's keys
then transmits the initiator's keys in Bluetooth Core Vol 3 Part H order.
It uses a static-random initiator identity address and does not rewrite
BSFuzzer's source. Full end-to-end success still requires an ESP32 monitor
authentication-success event (the host's event is not available to this VM).
This test is experimental; no physical ESP32 is connected in the author's test
environment. Do NOT interpret attempted Phase 3 as proof of bonding.

Note: the underlying BSFuzzer code prints sensitive ephemeral key material.
Keep full terminal logs and PCAPs private; share only the final report.
"""
from __future__ import annotations

import argparse
import hmac
import logging
import random
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
for search_path in (ROOT, ROOT / 'srcs', ROOT / 'libs', ROOT / 'libs' / 'boofuzz'):
    sys.path.insert(0, str(search_path))


def expected_responder_dhkey(sm):
    """Core Vol 3 Part H: Eb=f6(MacKey, Nb20, Na20, ra, IOcapB, B, A).

    All inputs follow the byte-order conventions in BSFuzzer's own
    calculate_DHKey_Check() method; return the wire-order 16-byte value.
    """
    from BSFuzz.libs.ble_decrypter.utils.kdf import bt_crypto_f6

    fields = (sm.mackey, sm.mrnd, sm.srnd, sm.r, sm.prsp,
              sm.ia, sm.ia_type, sm.ra, sm.ra_type)
    if any(x is None for x in fields):
        raise ValueError('Missing MacKey, last-round nonce, passkey, pairing response or address')
    if len(sm.prsp) < 4 or len(sm.r) != 16:
        raise ValueError('Invalid pairing response or passkey encoding')

    a1 = (sm.ia[::-1] + sm.ia_type)[::-1]  # initiator, as computed by BSFuzzer
    a2 = (sm.ra[::-1] + sm.ra_type)[::-1]  # responder, as computed by BSFuzzer
    iocap_b = sm.prsp[1:4][::-1]
    expected_internal = bt_crypto_f6(
        sm.mackey, sm.srnd[::-1], sm.mrnd[::-1], sm.r, iocap_b, a2, a1
    )
    return expected_internal[::-1]       # Scapy packet uses wire-order bytes


def recv_layer(packets, layer_name):
    """Find matching Scapy packet layer in received raw packets."""
    for pkt in reversed(packets):
        if pkt is not None and pkt.haslayer(layer_name):
            return pkt.getlayer(layer_name)
    return None


def summary(stage, detail):
    print(f'{stage:<28} {detail}', flush=True)


def plan_phase3(pairing_response):
    """Return ordered LE Secure Connections Phase 3 SMP messages per peer masks.

    Bytes of pairing_response must include SMP command byte followed by 6 fields.
    Key masks have bits EncKey(0), IdKey(1), SignKey(2), LinkKey(3).
    EncKey does NOT send LTK/EDIV/RAND when LE Secure Connections is used.
    """
    if not isinstance(pairing_response, (bytes, bytearray)) or len(pairing_response) != 7:
        raise ValueError('Expected 7-byte SMP Pairing Response including opcode')
    if pairing_response[0] != 0x02:
        raise ValueError('Expected SMP Pairing Response opcode 0x02')
    initiator_mask, responder_mask = pairing_response[5], pairing_response[6]
    def names(mask):
        result = []
        if mask & 0x02:
            result.extend(['SM_Identity_Information', 'SM_Identity_Address_Information'])
        if mask & 0x04:
            result.append('SM_Signing_Information')
        return result
    return names(initiator_mask), names(responder_mask), initiator_mask, responder_mask


class PairingPrerequisiteError(RuntimeError):
    """The BLE exchange did not reach the next required protocol stage."""


def check_pairing_stage(packet, sm):
    """Abort cleanly rather than attempting f4 with a missing peer public key.

    This is deliberately a *test-only* guard. It does not alter Bluetooth_SUL.py.
    Return results are checked *after* the existing RX processing has run.
    """
    if packet is None or not hasattr(packet, 'haslayer'):
        return
    if packet.haslayer('SM_Pairing_Request'):
        if sm.prsp is None:
            raise PairingPrerequisiteError(
                'The ESP32 Pairing Response was not received/decoded after the '
                'Pairing Request. No Passkey Entry rounds were attempted. '
                'Check the connection, SMP response timing, and ESP32 monitor.'
            )
    elif packet.haslayer('SM_Public_Key'):
        if sm.device_public_key_x is None or sm.device_public_key_y is None:
            raise PairingPrerequisiteError(
                'The ESP32 Public Key was not received/decoded after the '
                'initiator Public Key. The 20-round f4 exchange cannot begin '
                'without the peer key. Check packet loss, connection state, '
                'and whether the ESP32 sent SM_Public_Key.'
            )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--key-distribution', choices=('none', 'full'), default='full',
                    help='full: negotiate original keys and complete Phase 3 (default); none: no optional keys')
    ap.add_argument('--responder-timeout', type=float, default=12.0,
                    help='Seconds to wait for responder key distribution (default: 12)')
    ap.add_argument('--dhkey-only', action='store_true',
                    help='Stop after f6 verification (no LL encryption attempt)')
    ap.add_argument('--wait-seconds', type=float, default=8.0,
                    help='Wait after Phase 3 (default: 8 seconds)')
    args = ap.parse_args()

    from scapy.layers.bluetooth4LE import BTLE, BTLE_DATA, LL_ENC_REQ
    from scapy.layers.bluetooth import (L2CAP_Hdr, SM_Hdr, SM_Identity_Information,
        SM_Identity_Address_Information, SM_Signing_Information, SM_Failed)
    from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Log_Config.logger_config import configure_logger
    from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target
    from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL

    dev = config.device
    if dev.get('pairing_type') != 'sc_passkey' or dev.get('packet_layer') != 6:
        raise SystemExit('First set pairing_type="sc_passkey", packet_layer=6 in config.py')
    if '1' not in [str(v) for v in dev['return_handle_layer']] or '3' not in [str(v) for v in dev['return_handle_layer']]:
        raise SystemExit('For this test, return_handle_layer must include LL (1) and SMP (3)')

    layers = {0: 'adv_pkts', 1: 'll_pkts', 2: 'l2cap_pkts', 3: 'smp_pkts',
              4: 'att_pkts', 5: 'test_legency_pkts', 6: 'test_sc_pkts'}
    name = Path(dev['config_file']).stem
    out_dir = ROOT / 'result' / 'log_file' / 'Esp32'
    out_dir.mkdir(parents=True, exist_ok=True)
    configure_logger(name, str(out_dir / 'passkey_full_pairing_v4.log'), logging.DEBUG)
    driver = NRF52Dongle(port_name=dev['port_name'], logs_pcap=dev['logs_pcap'],
                         pcap_filename=str(out_dir / 'passkey_full_pairing_v4.pcap'))

    sul = None
    all_rx = []
    processed_rx = []
    state = {
        'rounds': 'NOT_RUN', 'dhkey': 'NOT_TESTED', 'enc': 'NOT_TESTED',
        'phase3': 'NOT_ATTEMPTED', 'reason': 'Not attempted',
    }
    try:
        iat, rat = int(dev['iat']), int(dev['rat'])
        address = dev['advertiser_address']

        def find_target(previous_address, previous_rat):
            return discover_target(driver, target_name=dev['target_name'],
                                   previous_address=previous_address,
                                   previous_rat=previous_rat, iat=iat,
                                   service_uuid=dev['target_service_uuid16'],
                                   timeout=dev['discovery_timeout'])

        if dev.get('auto_discover', False):
            address, rat = find_target(address, rat)
        print('\nTEST: one unmutated LE Secure Connections Passkey Entry attempt', flush=True)
        print(f'Target address: {address} (type {rat})', flush=True)

        sul = Bluetooth_SUL(
            driver, address, iat, rat, dev['role'], dev['rx_len'], dev['tx_len'],
            name, dev['key_path'], layers[dev['packet_layer']], dev['config_file'],
            return_handle_layer=[layers[x] for x in dev['return_handle_layer']],
            send_handle_layer=[layers[x] for x in dev['send_handle_layer']],
            passkey_entry=True,
            auto_discover_fn=(find_target if dev.get('auto_discover', False) else None),
            refresh_interval=dev.get('refresh_interval', 900)
        )

        # A distributed identity address must be public or STATIC random. The
        # original SUL generates an unconstrained 48-bit initiator address;
        # for this diagnostic, constrain its two MSBs to '11' (static random).
        # Address generation is modified only during SUL.data_prepare().
        if iat != 1:
            raise RuntimeError('v4 requires initiator address type iat=1 (static random)')
        original_data_prepare = sul.data_prepare

        def prepare_with_static_random_identity():
            original_bits = random.getrandbits
            used = [False]

            def static_random_once(bits):
                value = original_bits(bits)
                if bits == 48 and not used[0]:
                    used[0] = True
                    return (value & ((1 << 46) - 1)) | (3 << 46)
                return value

            random.getrandbits = static_random_once
            try:
                original_data_prepare()
            finally:
                random.getrandbits = original_bits
            if not used[0]:
                raise RuntimeError('SUL initiator address was not generated as expected')

        sul.data_prepare = prepare_with_static_random_identity

        # Observe packets that existing SUL receives WITHOUT changing its logic.
        original_receive = sul.packet_send_received

        def receive_with_capture(*a, **kw):
            packets = original_receive(*a, **kw)
            if isinstance(packets, list):
                all_rx.extend(packets)
            return packets

        sul.packet_send_received = receive_with_capture

        # Diagnostic only: disable *optional* Phase 3 key distribution for this
        # pairing attempt without changing any teammate source files. Both masks
        # must match the actual Pairing Request bytes, since f6 uses the
        # negotiation (spec's IOcap tuples/addresses) for DHKey checks.
        # In LE Secure Connections the LTK is *derived*, not sent as a Phase 3
        # key. A zero key distribution mask is legitimate for this experiment.
        if args.key_distribution == 'none':
            from scapy.compat import raw
            original_control = sul.packet_send_received_control
            num_rewritten = [0]

            def control_without_optional_keys(*call_args, **call_kwargs):
                candidate = call_kwargs.get('send_pkt')
                if candidate is None and call_args:
                    candidate = call_args[0]
                if candidate is not None and not isinstance(candidate, list) and candidate.haslayer('SM_Pairing_Request'):
                    req = candidate.getlayer('SM_Pairing_Request')
                    req.initiator_key_distribution = 0x00
                    req.responder_key_distribution = 0x00
                    sul.packet_construction.sm.set_preq(raw(candidate.getlayer('SM_Hdr')))
                    num_rewritten[0] += 1
                    print('DIAGNOSTIC PAIRING REQUEST: initiator/responder key distribution = 0x00/0x00', flush=True)
                return original_control(*call_args, **call_kwargs)

            sul.packet_send_received_control = control_without_optional_keys
        else:
            print('DIAGNOSTIC PAIRING REQUEST: 0x0f/0x0f requested; use Pairing Response to know final masks', flush=True)

        # Guard each protocol prerequisite before SUL can attempt the next step.
        # Previously a missing responder public key caused an opaque
        # TypeError in calculate_secure_confirm_value() on None[::-1].
        delegate_control = sul.packet_send_received_control

        def control_with_stage_checks(*call_args, **call_kwargs):
            candidate = call_kwargs.get('send_pkt')
            if candidate is None and call_args:
                candidate = call_args[0]
            result = delegate_control(*call_args, **call_kwargs)
            sm = sul.packet_construction.sm
            check_pairing_stage(candidate, sm)
            return result

        sul.packet_send_received_control = control_with_stage_checks

        sul.pre()  # existing pairing negotiation + public keys + 20 rounds + DHKey
        if args.key_distribution == 'none' and num_rewritten[0] != 1:
            raise RuntimeError('Expected exactly one Pairing Request; key distribution override may not have applied')

        sm = sul.packet_construction.sm
        checks = list(sm.peer_confirm_ok)
        good = len(checks) == 20 and all(v is True for v in checks)
        state['rounds'] = ('20/20 MATCH' if good and sm.passkey_round == 20
                           else f'INCOMPLETE (round={sm.passkey_round}, checks={len(checks)},'
                                f' match={sum(v is True for v in checks)},'
                                f' mismatch={sum(v is False for v in checks)})')

        if not good or sm.passkey_round != 20:
            state['reason'] = '20-round f4 exchange incomplete or mismatch: not attempting encryption.'
            return 2

        # The old script only checked the initiator's DHKey Check was generated.
        # This one checks the *received* responder DHKey Check independently.
        peer_check = recv_layer(all_rx, 'SM_DHKey_Check')
        if peer_check is None:
            state['dhkey'] = 'NOT OBSERVED'
            state['reason'] = 'No responder SM_DHKey_Check captured.'
            return 2

        expected = expected_responder_dhkey(sm)
        actual = bytes(peer_check.getfieldval('dhkey_check'))
        if not hmac.compare_digest(expected, actual):
            state['dhkey'] = 'MISMATCH'
            state['reason'] = ('Responder DHKey Check disagrees with f6; check f5/f6 inputs '
                               'and byte order before attempting link encryption.')
            return 2

        state['dhkey'] = 'MATCH (responder f6)'
        if args.dhkey_only:
            state['enc'] = 'NOT ATTEMPTED (--dhkey-only)'
            state['reason'] = 'DHKey verified; link encryption deliberately not tested.'
            return 0

        print('\nPHASE 2: initiating LL encryption with existing BSFuzzer LL logic', flush=True)
        pc = sul.packet_construction
        original_handle = pc.receive_packet_handler

        def handle_with_capture(pkt):
            decoded = original_handle(pkt)
            if decoded is not None and hasattr(decoded, 'haslayer'):
                processed_rx.append(decoded)
            return decoded

        pc.receive_packet_handler = handle_with_capture

        def poll_until(layer, timeout=5.0):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if recv_layer(processed_rx, layer) is not None:
                    return True
                data = driver.raw_receive()
                if data:
                    pkt = BTLE(data)
                    all_rx.append(pkt)
                    # Same existing protocol handler used during normal SUL processing.
                    processed = pc.receive_packet_handler(pkt)
                    if processed is not None:
                        print('Late RX:', processed.summary(), flush=True)
            return recv_layer(processed_rx, layer) is not None

        # Core LE-SC encryption starts with RAND=0 and EDIV=0, using the f5-derived LTK.
        enc_req = sul.get_packet('ll_enc_req_pkt')
        if enc_req is None or not enc_req.haslayer(LL_ENC_REQ):
            state['enc'] = 'NOT ATTEMPTED'
            state['reason'] = 'Cannot build LL_ENC_REQ with existing packet constructor.'
            return 2
        enc_req[LL_ENC_REQ].rand = 0
        enc_req[LL_ENC_REQ].ediv = 0
        sul.packet_send_received_control(send_pkt=enc_req)

        if not poll_until('LL_ENC_RSP', timeout=5.0):
            state['enc'] = 'NO LL_ENC_RSP'
            state['reason'] = 'ESP32 did not complete the first LL encryption exchange.'
            return 2
        if not poll_until('LL_START_ENC_REQ', timeout=5.0):
            state['enc'] = 'NO LL_START_ENC_REQ'
            state['reason'] = 'ESP32 has not begun the LL encryption handshake.'
            return 2

        # The LL_START_ENC_REQ handler has set up encryption state in the existing code.
        # This reply must be encrypted; sul.packet_send_received_control handles it.
        start_rsp = sul.get_packet('ll_start_enc_rsp_pkt')
        if start_rsp is None:
            state['enc'] = 'NO TX LL_START_ENC_RSP'
            state['reason'] = 'Could not construct central encryption-start response.'
            return 2
        sul.packet_send_received_control(send_pkt=start_rsp)
        if not poll_until('LL_START_ENC_RSP', timeout=5.0):
            state['enc'] = 'NO VERIFIED LL_START_ENC_RSP'
            state['reason'] = ('No successfully decoded responder LL_START_ENC_RSP. '
                               'Inspect LL AES-CCM/MIC handling and ESP32 events.')
            return 2

        state['enc'] = 'LL_START_ENC_RSP decoded'
        state['reason'] = 'LL encryption handshake observed; checking negotiated Phase 3.'

        # --- Phase 3: responder keys first, then initiator keys (LE SC). ---
        # sm.prsp is SM_Hdr + Pairing Response fields (7 octets). The last
        # two bytes are initiator and responder key-distribution masks.
        try:
            init_names, resp_names, init_mask, resp_mask = plan_phase3(sm.prsp)
        except ValueError as exc:
            state['phase3'] = 'INVALID PAIRING RESPONSE'
            state['reason'] = str(exc)
            return 2
        print(f'Negotiated: initiator mask=0x{init_mask:02x}, responder mask=0x{resp_mask:02x}', flush=True)
        print('Expected responder Phase 3:', resp_names or '(none)', flush=True)
        print('To send initiator Phase 3:', init_names or '(none)', flush=True)
        # 0x08 is LinkKey for cross-transport distribution; not implemented.
        if init_mask & 0x08 or resp_mask & 0x08:
            print('WARNING: cross-transport LinkKey bit present; not handled by this diagnostic.', flush=True)

        def pump_for(seconds):
            deadline = time.monotonic() + max(0.0, seconds)
            while time.monotonic() < deadline:
                data = driver.raw_receive()
                if data:
                    pkt = BTLE(data)
                    all_rx.append(pkt)
                    try:
                        decoded = pc.receive_packet_handler(pkt)
                        if decoded is not None and hasattr(decoded, 'haslayer'):
                            if decoded.haslayer('SM_Hdr'):
                                print('Decrypted SMP RX:', decoded.summary(), flush=True)
                    except Exception as exc:
                        print('Phase 3 decode warning:', repr(exc), flush=True)

        def observed_smp():
            # Record first occurrences in order. Repeated link-layer retries do
            # not count as newly distributed keys.
            names = []
            for pkt in processed_rx:
                if pkt is None or not hasattr(pkt, 'haslayer'):
                    continue
                if pkt.haslayer('SM_Failed'):
                    return names, True
                for name in ('SM_Identity_Information', 'SM_Identity_Address_Information',
                             'SM_Signing_Information'):
                    if pkt.haslayer(name) and name not in names:
                        names.append(name)
            return names, False

        if not pc.encrypted or not pc.ll_enc.ll_encryption:
            state['phase3'] = 'NOT READY: ENCRYPTION STATE FALSE'
            return 2

        if resp_names:
            deadline = time.monotonic() + max(0.0, args.responder_timeout)
            while time.monotonic() < deadline:
                observed, peer_failed = observed_smp()
                if peer_failed or all(name in observed for name in resp_names):
                    break
                pump_for(0.15)
            observed, peer_failed = observed_smp()
            if peer_failed:
                state['phase3'] = 'PEER SENT PAIRING FAILED'
                return 2
            if not all(name in observed for name in resp_names):
                state['phase3'] = f'RESPONDER KEYS MISSING: {observed!r}'
                state['reason'] = ('Expected responder keys were not observed in decoded '
                                   'encrypted SMP packets; no initiator keys sent.')
                return 2
            # Enforce order, do not treat out-of-order messages as success.
            filtered = [x for x in observed if x in resp_names]
            if filtered != resp_names:
                state['phase3'] = f'RESPONDER KEYS OUT OF ORDER: {filtered!r}'
                return 2
        else:
            observed = []

        print('Responder Phase 3 keys observed:', observed or '(none)', flush=True)
        for packet_name in init_names:
            if packet_name == 'SM_Identity_Information':
                payload = SM_Identity_Information(irk=pc.ll_enc.get_irk())
            elif packet_name == 'SM_Identity_Address_Information':
                # Use *initiator* identity (not ESP32 advertiser address).
                payload = SM_Identity_Address_Information(atype=1, address=sul.master_address)
            elif packet_name == 'SM_Signing_Information':
                payload = SM_Signing_Information(csrk=pc.ll_enc.get_csrk())
            else:
                raise AssertionError(packet_name)
            clear = (BTLE(access_addr=pc.access_address) / BTLE_DATA() /
                     L2CAP_Hdr() / SM_Hdr() / payload)
            # Bypass SUL.packet_send_received_control: it can encrypt twice
            # when pc.encrypted is True. Encrypt exactly ONCE, transmit once.
            encrypted = pc.encryption_check(clear)
            driver.send(encrypted, print_tx=False)
            print('Initiator Phase 3 TX:', packet_name, flush=True)
            pump_for(0.8)

        state['phase3'] = ('NEGOTIATED KEYS EXCHANGED (host-observed)' if init_names or resp_names
                           else 'NO OPTIONAL KEYS NEGOTIATED')
        state['reason'] = ('Phase 3 code path reached. Hardware pairing success '
                           'requires ESP32 AUTH_CMPL_EVT success=true; check monitor.')

        # Do not disconnect immediately; let later events be observed by ESP monitor.
        deadline = time.monotonic() + max(0., args.wait_seconds)
        while time.monotonic() < deadline:
            data = driver.raw_receive()
            if data:
                pkt = BTLE(data)
                all_rx.append(pkt)
                try:
                    decoded = pc.receive_packet_handler(pkt)
                    if decoded is not None:
                        print('Post-encryption RX:', decoded.summary(), flush=True)
                except Exception as exc:
                    print('Post-encryption decode warning:', repr(exc), flush=True)
        return 0
    finally:
        print('\n' + '=' * 64)
        print('PASSKEY FULL PAIRING v4.1 — RESULTS')
        summary('Key distribution requested:', args.key_distribution)
        summary('20-round f4 confirmations:', state['rounds'])
        summary('Responder DHKey Check (f6):', state['dhkey'])
        summary('Link-layer encryption:', state['enc'])
        print('Interpretation:', state['reason'])
        print('Authentication/bonding: NOT PROVEN BY THIS SCRIPT; require ESP32 success=true event.')
        summary('Phase 3:', state['phase3'])
        print('IMPORTANT: full pairing is only verified if ESP32 reports authentication success.')
        print('No SUL.post() call: avoids v1 early LL_TERMINATE_IND.', flush=True)
        print('=' * 64)
        # Closing the port does NOT prove completed pairing; in incomplete cases the
        # ESP32 may later time out. Do not misread that timeout as an f4 failure.
        try:
            driver.close()
        except Exception as exc:
            print('Driver close warning:', repr(exc), file=sys.stderr)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nInterrupted: pairing not completed.', file=sys.stderr)
        sys.exit(130)
    except PairingPrerequisiteError as exc:
        print('\nPAIRING SETUP INCOMPLETE:', str(exc), file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        print('\nPASSKEY DIAGNOSTIC ERROR:', repr(exc), file=sys.stderr)
        traceback.print_exc()
        sys.exit(1)
