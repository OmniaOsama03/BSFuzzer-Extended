"""Opt-in, narrowly bounded continuation for a MUTATED SMP Pairing Confirm.

BLE SC Passkey round: send mutated initiator Confirm, await actual peer Confirm,
then send the ORIGINAL initiator Random for that SAME round, observe, stop.
The Random is required for the peer to check the preceding Confirm. It is NOT
recomputed, substituted or fuzzed, and no further pairing suffix is sent.

If responder Confirm is missing, failed or disconnected: NO Random is sent.
No RF delivery / Bluetooth specification violation is inferred.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import time

from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import observe_after_one_send


def continue_confirm_with_reference_random(sul, *, timeout_seconds,
                                          receive=None, decode=None, clock=None,
                                          observe=observe_after_one_send):
    """Used solely as execute_early's observer for `confirm` mutation.

    Requirements:
      - Active link, unencrypted Passkey Entry.
      - Verified peer Confirm PDU received *after* the altered Confirm TX.
      - One normal Random PDU with bytes exactly equal to already chosen mrnd.
      - No spec verdict, no passkey-round advancement or suffix.
    """
    if not 0 < timeout_seconds <= 120:
        raise ValueError('observation timeout must be in (0,120] seconds')
    if clock is None:
        clock = time.monotonic
    if receive is None:
        receive = sul.driver.raw_receive
    if decode is None:
        from scapy.layers.bluetooth4LE import BTLE
        decode = BTLE
    pc = sul.packet_construction
    if pc.encrypted or pc.ll_enc.ll_encryption or not sul.passkey_entry:
        raise RuntimeError('confirm_followup_requires_unencrypted_passkey_connection')
    sm = pc.sm
    reference = getattr(sm, 'mrnd', None)
    if not isinstance(reference, (bytes, bytearray)) or len(reference) != 16:
        raise RuntimeError('confirm_followup_original_random_not_available')
    # Do not generate a new mrnd or a new confirm. The data chosen by the
    # inherited reference during the mutated Confirm construction is frozen.
    reference = bytes(reference)
    report = {
        'mode': 'explicit_confirm_then_original_random_one_step',
        'outcome': 'peer_confirm_not_observed',
        'reference_random_transmission': 'not_attempted',
        'reference_random_driver_send_returned': False,
        'reference_random_sha256': hashlib.sha256(reference).hexdigest(),
        'raw_frames_during_confirm_wait': 0,
        'active_link_frames_during_confirm_wait': 0,
        'layer_counts_during_confirm_wait': {},
        'reference_random_was_not_recomputed_or_mutated': True,
        'further_smp_suffix_sent': False,
        'spec_validation': 'not_evaluated',
        'fault_classification': 'not_assessed',
        'air_delivery': 'not_proven',
    }
    # Preserve partial transmission evidence even if the receive observer throws.
    sul.stage335_confirm_followup_evidence = report
    observed = Counter()
    deadline = clock() + timeout_seconds
    verified_new_peer_confirm = False
    while clock() < deadline:
        raw_rx = receive()
        if not raw_rx:
            continue
        report['raw_frames_during_confirm_wait'] += 1
        try:
            packet = decode(raw_rx)
        except Exception:
            observed['decode_error'] += 1
            continue
        if getattr(packet, 'access_addr', None) != pc.access_address:
            observed['other_access_address'] += 1
            continue
        report['active_link_frames_during_confirm_wait'] += 1
        if packet.haslayer('SM_Failed'):
            observed['SM_Failed'] += 1
            report['outcome'] = 'peer_pairing_failed_before_random'
            break
        if packet.haslayer('LL_TERMINATE_IND'):
            observed['LL_TERMINATE_IND'] += 1
            report['outcome'] = 'link_terminated_before_random'
            break
        if packet.haslayer('SM_Confirm'):
            observed['SM_Confirm'] += 1
            # Same receive path used for the Stage 3.2 reference pairing.
            pc.receive_packet_handler(packet)
            peer = packet.getlayer('SM_Confirm').getfieldval('confirm')
            if not isinstance(peer, (bytes, bytearray)) or len(peer) != 16 or sm.peer_confirm != peer:
                report['outcome'] = 'invalid_peer_confirm_or_handler_state'
                break
            verified_new_peer_confirm = True
            break
        observed['other_active_link_frame'] += 1
    report['layer_counts_during_confirm_wait'] = dict(sorted(observed.items()))
    if not verified_new_peer_confirm:
        return report

    from scapy.compat import raw
    random_frame = sul.get_packet('pairing_random_pkt')
    if (random_frame is None or isinstance(random_frame, list) or
            not random_frame.haslayer('SM_Random') or not random_frame.haslayer('SM_Hdr')):
        report['outcome'] = 'original_random_packet_construction_failed'
        return report
    actual = random_frame.getlayer('SM_Random').getfieldval('random')
    if not isinstance(actual, (bytes, bytearray)) or bytes(actual) != reference:
        report['outcome'] = 'random_differs_from_original_no_transmission'
        return report
    smp = raw(random_frame.getlayer('SM_Hdr'))
    if smp != b'\x04' + reference:
        report['outcome'] = 'random_smp_layout_mismatch_no_transmission'
        return report
    if smp not in raw(random_frame):
        report['outcome'] = 'random_not_serialized_no_transmission'
        return report
    report['reference_random_transmission'] = 'attempted'
    sul.driver.send(random_frame)
    report['reference_random_driver_send_returned'] = True
    observation = observe(sul, timeout_seconds=timeout_seconds)
    report['after_reference_random_observation'] = observation
    report['outcome'] = observation['outcome']
    report['continuation_stopped_after_exactly_one_original_random'] = True
    return report
