"""Stage 3.3.3 development-only, one-case, fail-closed SMP mutation probe.

This intentionally does NOT change production SemFuzz, the oracle, or the
Stage 3.2 reference procedure. Supported targets are exactly the 16-octet
SM_Random.random field at one selected 1..20 round, and the 16-octet
SM_DHKey_Check.dhkey_check field after twenty verified rounds.

Policy: send ONE original seeded mutant, observe without resending, then stop.
No post-mutation canonical suffix, cryptographic recomputation, automatic
repair, or compliance verdict. The inherited unmutated prefix uses the proven
Stage 3.2 strict SMP response handling.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import os
import time

from BSFuzz.srcs.Send_Packet.passkey_complete import STAGE31_PREFIX
from BSFuzz.srcs.Send_Packet.passkey_prefix import replay_passkey_prefix


TARGETS = {
    'random': ('pairing_random_pkt', 'SM_Random', 'random'),
    'dhkey_check': ('pairing_dhkey_check_pkt', 'SM_DHKey_Check', 'dhkey_check'),
}


class MutationProbeError(RuntimeError):
    def __init__(self, reason, stage):
        self.reason = reason
        self.stage = stage
        super().__init__(f'{reason} at {stage}')


@dataclass(frozen=True)
class InjectionPoint:
    target: str
    round_index: int | None
    token_index: int
    prefix: tuple[str, ...]


def select_injection_point(target: str, round_index: int | None) -> InjectionPoint:
    if target not in TARGETS:
        raise ValueError('Only random and dhkey_check are approved in this development probe')
    if target == 'random':
        if type(round_index) is not int or not 1 <= round_index <= 20:
            raise ValueError('random requires a confirmation round from 1 to 20')
        indices = [i for i, token in enumerate(STAGE31_PREFIX)
                   if token == 'smp_pairing_random_pkt']
        index = indices[round_index - 1]
    else:
        if round_index is not None:
            raise ValueError('dhkey_check must not specify a confirmation round')
        index = STAGE31_PREFIX.index('smp_pairing_dhkey_check_pkt')
    return InjectionPoint(target, round_index, index, tuple(STAGE31_PREFIX[:index]))


def validate_original_seed(seed, *, target, xml_width):
    """Apply the existing Stage 2 XML acceptance policy; no fallback widths."""
    from BSFuzz.srcs.Test_Seq_Generation.mutation_execution import validate_field_mutation

    pkt_name, layer, field = TARGETS[target]
    if (not isinstance(seed, list) or len(seed) != 4 or
            seed[:3] != [pkt_name, layer, field]):
        raise MutationProbeError('seed_target_not_approved', 'preflight')
    check = validate_field_mutation(seed, xml_width)
    if not check.ready:
        raise MutationProbeError(check.reason, 'xml_preflight')
    if check.bit_length != 128:
        raise MutationProbeError('expected_exactly_128_bit_xml_field', 'xml_preflight')
    if len(check.value_bytes) != 16:
        raise MutationProbeError('target_requires_exactly_16_octets', 'preflight')
    return check.value_bytes


def prepare_mutated_packet(sul, *, target, seed_bytes):
    """Call inherited get_packet once, then change exactly one SMP field.

    No computation occurs after the mutation; the original SM cryptographic
    state is NOT rewritten to match the new wire bytes. If packet construction
    unexpectedly changes any other portion of the SMP payload, abort before TX.
    """
    from scapy.compat import raw

    if target not in TARGETS or not isinstance(seed_bytes, bytes) or len(seed_bytes) != 16:
        raise MutationProbeError('unapproved_target_or_bytes', 'construct')
    pc = sul.packet_construction
    if pc.encrypted or pc.ll_enc.ll_encryption:
        raise MutationProbeError('only_unencrypted_smp_supported', 'construct')
    name, layer_name, field_name = TARGETS[target]
    pkt = sul.get_packet(name)
    if pkt is None or isinstance(pkt, list) or not pkt.haslayer(layer_name) or not pkt.haslayer('SM_Hdr'):
        raise MutationProbeError('wrong_or_missing_smp_packet', 'construct')
    before = bytes(pkt.getlayer(layer_name).getfieldval(field_name))
    if len(before) != 16:
        raise MutationProbeError('reference_field_wrong_length', 'construct')
    if before == seed_bytes:
        raise MutationProbeError('mutation_equals_original_reference_value', 'construct')
    before_smp = raw(pkt.getlayer('SM_Hdr'))
    # SM_Hdr command is one byte; approved SMP payload is exactly 16 octets.
    if len(before_smp) != 17 or before_smp[1:] != before:
        raise MutationProbeError('unexpected_smp_layout', 'construct')
    pkt.getlayer(layer_name).setfieldval(field_name, seed_bytes)
    after_smp = raw(pkt.getlayer('SM_Hdr'))
    if after_smp != before_smp[:1] + seed_bytes:
        raise MutationProbeError('mutation_changed_unapproved_smp_bytes', 'construct')
    # Check that a full frame is actually serializable and its SMP bytes are
    # present. Only the driver itself can report attempting to send it.
    wire = raw(pkt)
    if after_smp not in wire:
        raise MutationProbeError('serialized_smp_not_in_frame', 'construct')
    return pkt, {
        'reference_field_sha256': hashlib.sha256(before).hexdigest(),
        'mutation_field_sha256': hashlib.sha256(seed_bytes).hexdigest(),
        'serialized_frame_sha256': hashlib.sha256(wire).hexdigest(),
        'serialized_frame_size': len(wire),
        'smp_command_hex': before_smp[:1].hex(),
        'smp_payload_exact_seed_verified': True,
        'mutated_field_only_within_smp_verified': True,
        'crypto_state_not_recomputed_after_mutation': True,
    }


def observe_after_one_send(sul, *, timeout_seconds, monotonic=None, decode=None):
    """Receive after one mutation; never call an SMP send/receive helper.

    Raw frames are filtered by active link access address. Observations are
    neither spec verdicts nor proof of on-air delivery. No decoded SMP message
    is fed into the inherited state machine after injecting the mutation.
    """
    if timeout_seconds <= 0:
        raise ValueError('observation timeout must be positive')
    if monotonic is None:
        monotonic = time.monotonic
    if decode is None:
        from scapy.layers.bluetooth4LE import BTLE
        decode = BTLE
    # Explicit opt-in for development validation, not a silent timing change to
    # frozen experiments. Initialise before starting the observation deadline.
    oracle_capture = os.environ.get('BSFUZZ_ORACLE_RX_CAPTURE') == '1'
    if oracle_capture:
        from BSFuzz.srcs.Oracle.adapters.campaign_wire import record_rx
        oracle_rx = []
        oracle_capture_errors = 0
        oracle_start_ns = time.monotonic_ns()
    end = monotonic() + timeout_seconds
    counts = Counter()
    events = []
    received = 0
    matched = 0
    while monotonic() < end:
        data = sul.driver.raw_receive()
        if not data:
            continue
        received += 1
        try:
            packet = decode(data)
        except Exception:
            counts['decode_error'] += 1
            continue
        if getattr(packet, 'access_addr', None) != sul.packet_construction.access_address:
            counts['different_access_address'] += 1
            continue
        matched += 1
        names = [name for name in (
            'SM_Failed', 'SM_Random', 'SM_Confirm', 'SM_DHKey_Check',
            'LL_TERMINATE_IND', 'LL_REJECT_IND', 'LL_REJECT_EXT_IND',
        ) if packet.haslayer(name)]
        if oracle_capture:
            # This does not participate in the original stop/response logic.
            # Record an explicit link to the old event if one will be retained.
            try:
                record = record_rx(data, packet, sul.driver, sul.packet_construction,
                                   matched - 1, time.monotonic_ns() - oracle_start_ns,
                                   len(events) if names else None)
                if record is not None and len(names) <= 1:
                    oracle_rx.append(record)
            except Exception:
                oracle_capture_errors += 1
        counts.update(names or ['other_matching_link_frame'])
        if names:
            event = {'layers': names}
            if 'SM_Failed' in names:
                try:
                    failure = packet.getlayer('SM_Failed')
                    event['smp_failure_code'] = int(failure.getfieldval('reason'))
                except (AttributeError, TypeError, ValueError):
                    event['smp_failure_code'] = None
            events.append(event)
            # A peer rejection or link teardown is a terminal observation.
            if 'SM_Failed' in names or 'LL_TERMINATE_IND' in names:
                break
    if counts['SM_Failed']:
        outcome = 'peer_pairing_failed_observed'
    elif counts['LL_TERMINATE_IND']:
        outcome = 'peer_terminated_observed'
    elif matched:
        outcome = 'matching_link_traffic_only_no_definitive_verdict'
    else:
        outcome = 'no_matching_link_response_observed'
    result = {
        'outcome': outcome,
        'raw_frames_received': received,
        'active_link_frames_received': matched,
        'layer_counts': dict(sorted(counts.items())),
        'protocol_events': events,
        'observation_window_max_seconds': timeout_seconds,
        'spec_validation': 'not_evaluated',
        'fault_classification': 'not_assessed',
        'air_delivery': 'not_proven',
    }
    if oracle_capture:
        result['oracle_rx_v1'] = {'records': oracle_rx, 'capture_errors': oracle_capture_errors}
        # Separate, explicitly opted-in development observation. The original
        # terminal outcome and all original counters remain unchanged. Never
        # issue another send or call the protocol handler here.
        if (outcome == 'peer_pairing_failed_observed' and events and
                events[-1]['layers'] == ['SM_Failed'] and oracle_rx and
                oracle_rx[-1]['legacy_event_position'] == len(events) - 1 and
                oracle_rx[-1]['code'] == 5 and
                os.environ.get('BSFUZZ_ORACLE_POST_FAILURE_CAPTURE') == '1'):
            from BSFuzz.srcs.Oracle.adapters.campaign_exchange import capture_post_failure
            result['oracle_post_failure_v1'] = capture_post_failure(sul, decode)
    return result


def execute_one_mutation(sul, *, point, seed_bytes, stage_timeout, observation_timeout,
                         observer=observe_after_one_send):
    """One full strict unmutated prefix -> one mutation TX -> observe -> STOP."""
    if not getattr(sul, 'passkey_entry', False):
        raise MutationProbeError('passkey_entry_not_enabled', 'before_connection')
    if int(getattr(sul, 'iat', -1)) != 1:
        raise MutationProbeError('static_random_central_required', 'before_connection')
    if 'll_pkts' not in sul.return_handle_layer or 'smp_pkts' not in sul.return_handle_layer:
        raise MutationProbeError('ll_smp_rx_handlers_required', 'before_connection')
    if stage_timeout <= 0 or observation_timeout <= 0:
        raise ValueError('timeouts must be positive')
    trace = {
        'status': 'not_started', 'stage': 'before_connection',
        'prefix_verified_rounds': 0, 'mutation_transmission': 'not_attempted',
        'driver_send_returned': False,
        'device_observation': 'not_observed', 'continuation': 'none_after_mutation',
        'spec_validation': 'not_evaluated', 'fault_classification': 'not_assessed',
        'device_authentication_verified': False,
        'air_delivery': 'not_proven', 'error_reason': None,
    }
    old_strict = getattr(sul, 'passkey_strict_receive', False)
    old_timeout = getattr(sul, 'passkey_response_timeout_seconds', None)
    sul.passkey_strict_receive = True
    sul.passkey_response_timeout_seconds = stage_timeout
    sul.oracle_prefix_exchange_v1 = None
    try:
        trace['stage'] = 'unmutated_prefix'
        replay_passkey_prefix(sul, point.prefix, STAGE31_PREFIX)
        trace['prefix_verified_rounds'] = sul.passkey_progress['verified_rounds']
        expected_rounds = point.round_index - 1 if point.target == 'random' else 20
        if trace['prefix_verified_rounds'] != expected_rounds:
            raise MutationProbeError('prerequisite_round_count_mismatch', 'unmutated_prefix')
        sm = sul.packet_construction.sm
        if (sm.passkey_round != expected_rounds or
                len(sm.peer_confirm_ok) != expected_rounds or
                any(value is not True for value in sm.peer_confirm_ok)):
            raise MutationProbeError('unverified_sm_round_state', 'unmutated_prefix')
        if point.target == 'random' and (
                not isinstance(sm.peer_confirm, (bytes, bytearray)) or
                len(sm.peer_confirm) != 16):
            raise MutationProbeError('missing_peer_confirm_for_target_round', 'unmutated_prefix')
        if point.target == 'dhkey_check' and (
                not isinstance(sm.dhkey_check, (bytes, bytearray)) or
                len(sm.dhkey_check) != 16 or
                not isinstance(sm.mackey, (bytes, bytearray)) or
                len(sm.mackey) != 16):
            raise MutationProbeError('missing_dhkey_prerequisites', 'unmutated_prefix')
        trace['stage'] = 'mutation_construction'
        pkt, verification = prepare_mutated_packet(sul, target=point.target, seed_bytes=seed_bytes)
        trace['packet_verification'] = verification
        trace['stage'] = 'mutation_send_attempt'
        # This is the ONLY mutation TX; no retransmissions by the host code.
        # Mark as attempted BEFORE the driver call, just as Stage 2 did.
        trace['mutation_transmission'] = 'attempted'
        from BSFuzz.srcs.Oracle.adapters.campaign_timeline import mark
        mark(sul, 'target', True)
        sul.driver.send(pkt)
        trace['driver_send_returned'] = True
        trace['status'] = 'mutation_send_attempted'
        trace['stage'] = 'post_mutation_observation'
        observation = observer(sul, timeout_seconds=observation_timeout)
        trace['observation'] = observation
        trace['device_observation'] = observation['outcome']
        trace['stage'] = 'observation_finished'
        trace['status'] = 'observation_recorded'
    except KeyboardInterrupt:
        trace['status'] = 'interrupted'
        trace['error_reason'] = 'keyboard_interrupt'
        raise
    except Exception as exc:
        trace['status'] = 'not_completed'
        trace['error_reason'] = getattr(exc, 'reason', type(exc).__name__)
        trace['stage'] = getattr(exc, 'stage', trace['stage'])
    finally:
        # A strict-prefix error can occur after several valid rounds. Preserve
        # partial progress rather than reporting an incorrect zero-round setup.
        progress = getattr(sul, 'passkey_progress', {})
        trace['prefix_verified_rounds'] = progress.get('verified_rounds',
                                                       trace['prefix_verified_rounds'])
        trace['prefix_phase'] = progress.get('phase', 'unknown')
        trace['prefix_receive_diagnostics'] = list(getattr(sul, 'passkey_reference_rx_stats', []))
        from BSFuzz.srcs.Oracle.adapters.campaign_timeline import finish
        finish(sul, trace)
        prefix_exchange = getattr(sul, 'oracle_prefix_exchange_v1', None)
        if prefix_exchange is not None:
            trace['oracle_prefix_exchange_v1'] = prefix_exchange
        sul.passkey_strict_receive = old_strict
        if old_timeout is None:
            if hasattr(sul, 'passkey_response_timeout_seconds'):
                delattr(sul, 'passkey_response_timeout_seconds')
        else:
            sul.passkey_response_timeout_seconds = old_timeout
    return trace
