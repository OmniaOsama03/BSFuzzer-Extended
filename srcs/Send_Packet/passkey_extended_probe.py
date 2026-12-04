"""Stage 3.3.4: bounded Passkey Entry field probes, never a campaign/oracle.

Unmutated strict prerequisites -> exactly ONE existing seed payload -> observe -> stop.
This module does not implement cryptographic repair, speculative continuation,
state-mutation mapping, or SMP payload mutation inside invalid LL ciphertext.

All field layouts are explicit: byte offsets refer to the SMP PDU (including
its one-byte command), NOT to an inferred Scapy packet header. Refuse mismatches.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from BSFuzz.srcs.Send_Packet.passkey_complete import STAGE31_PREFIX
from BSFuzz.srcs.Send_Packet.passkey_prefix import replay_passkey_prefix
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import (
    MutationProbeError, observe_after_one_send,
)


@dataclass(frozen=True)
class FieldTarget:
    packet: str
    layer: str
    field: str
    length: int
    smp_offset: int
    round_specific: bool = False
    numeric: bool = False


# A target appearing here is NOT a claim that every stored seed is executable.
# Only the listed SMP payload field is eligible, never BTLE_DATA/L2CAP/SM_Hdr.
FIELD_TARGETS = {
    'confirm': FieldTarget('pairing_confirm_pkt', 'SM_Confirm', 'confirm', 16, 1, True),
    'public_key_x': FieldTarget('pairing_public_key_pkt', 'SM_Public_Key', 'key_x', 32, 1),
    'public_key_y': FieldTarget('pairing_public_key_pkt', 'SM_Public_Key', 'key_y', 32, 33),
    'request_iocap': FieldTarget('pairing_request_pkt', 'SM_Pairing_Request', 'iocap', 1, 1, numeric=True),
    'request_oob': FieldTarget('pairing_request_pkt', 'SM_Pairing_Request', 'oob', 1, 2, numeric=True),
    'request_authentication': FieldTarget('pairing_request_pkt', 'SM_Pairing_Request', 'authentication', 1, 3, numeric=True),
    'request_key_size': FieldTarget('pairing_request_pkt', 'SM_Pairing_Request', 'max_key_size', 1, 4, numeric=True),
    'request_initiator_keys': FieldTarget('pairing_request_pkt', 'SM_Pairing_Request', 'initiator_key_distribution', 1, 5, numeric=True),
    'request_responder_keys': FieldTarget('pairing_request_pkt', 'SM_Pairing_Request', 'responder_key_distribution', 1, 6, numeric=True),
}


@dataclass(frozen=True)
class EarlyPoint:
    target: str
    round_index: int | None
    token_index: int
    prefix: tuple[str, ...]


def select_early_point(target: str, round_number: int | None) -> EarlyPoint:
    info = FIELD_TARGETS.get(target)
    if info is None:
        raise ValueError('unsupported early SMP payload target')
    if info.round_specific:
        if type(round_number) is not int or not 1 <= round_number <= 20:
            raise ValueError('Pairing Confirm requires a round 1..20')
        steps = [i for i, token in enumerate(STAGE31_PREFIX)
                 if token == 'smp_pairing_confirm_pkt']
        index = steps[round_number - 1]
    else:
        if round_number is not None:
            raise ValueError('This packet has no confirmation-round parameter')
        index = STAGE31_PREFIX.index('smp_' + info.packet)
    return EarlyPoint(target, round_number, index, tuple(STAGE31_PREFIX[:index]))


def validate_exact_seed(seed, *, target: str, xml_width):
    """Use inherited XML range policy AND refuse byte-length conversion.

    Note: original BSFuzzer can accept odd-length byte strings whose *numeric*
    value fits the XML width. This strict probe declines such a case, records
    it as unsupported, and never edits the original seed or its XML.
    """
    from BSFuzz.srcs.Test_Seq_Generation.mutation_execution import validate_field_mutation
    info = FIELD_TARGETS[target]
    if not (isinstance(seed, list) and len(seed) == 4 and
            seed[:3] == [info.packet, info.layer, info.field]):
        raise MutationProbeError('seed_field_not_approved', 'preflight')
    check = validate_field_mutation(seed, xml_width)
    if not check.ready:
        raise MutationProbeError(check.reason, 'xml_preflight')
    if check.bit_length != info.length * 8:
        raise MutationProbeError('xml_width_does_not_match_explicit_layout', 'preflight')
    if len(check.value_bytes) != info.length:
        raise MutationProbeError('seed_octet_length_not_exact', 'preflight')
    return check.value_bytes


def _get_value(layer, info: FieldTarget):
    value = layer.getfieldval(info.field)
    if info.numeric:
        if type(value) is not int or not 0 <= value < 256:
            raise MutationProbeError('unexpected_reference_numeric_type', 'construct')
        return bytes([value])
    if not isinstance(value, (bytes, bytearray)) or len(value) != info.length:
        raise MutationProbeError('unexpected_reference_bytes_type', 'construct')
    return bytes(value)


def _make_payload(sul, *, target: str, seed_bytes: bytes):
    from scapy.compat import raw
    info = FIELD_TARGETS[target]
    if not isinstance(seed_bytes, bytes) or len(seed_bytes) != info.length:
        raise MutationProbeError('seed_byte_length_mismatch', 'construct')
    pc = sul.packet_construction
    if pc.encrypted or pc.ll_enc.ll_encryption:
        raise MutationProbeError('expected_unencrypted_initial_smp', 'construct')
    pkt = sul.get_packet(info.packet)  # inherited original on-wire constructor
    if pkt is None or isinstance(pkt, list) or not pkt.haslayer(info.layer) or not pkt.haslayer('SM_Hdr'):
        raise MutationProbeError('wrong_or_missing_smp_packet', 'construct')
    smp_before = raw(pkt.getlayer('SM_Hdr'))
    orig_value = _get_value(pkt.getlayer(info.layer), info)
    pos = info.smp_offset
    if len(smp_before) != (65 if info.layer == 'SM_Public_Key' else
                           7 if info.layer == 'SM_Pairing_Request' else 17):
        raise MutationProbeError('smp_pdu_layout_wrong_length', 'construct')
    if smp_before[pos:pos + info.length] != orig_value:
        raise MutationProbeError('field_layout_does_not_match_reference', 'construct')
    if orig_value == seed_bytes:
        raise MutationProbeError('mutation_equals_original_value', 'construct')
    mutated_field = int.from_bytes(seed_bytes, 'big') if info.numeric else seed_bytes
    pkt.getlayer(info.layer).setfieldval(info.field, mutated_field)
    smp_after = raw(pkt.getlayer('SM_Hdr'))
    expected = smp_before[:pos] + seed_bytes + smp_before[pos+info.length:]
    if smp_after != expected:
        raise MutationProbeError('changed_unapproved_smp_bytes', 'construct')
    full_wire = raw(pkt)
    if smp_after not in full_wire:
        raise MutationProbeError('mutated_smp_not_serialized_in_frame', 'construct')
    return pkt, {
        'smp_payload_exact_seed_verified': True,
        'only_approved_smp_payload_bytes_changed': True,
        'reference_field_sha256': hashlib.sha256(orig_value).hexdigest(),
        'mutation_field_sha256': hashlib.sha256(seed_bytes).hexdigest(),
        'serialized_frame_sha256': hashlib.sha256(full_wire).hexdigest(),
        'smp_command_hex': smp_before[:1].hex(),
        'source_packet': info.packet,
        'payload_field': info.field,
        'mutation_applied_without_recomputing_dependents': True,
    }


def execute_early(sul, *, point: EarlyPoint, seed_bytes: bytes,
                  stage_timeout: float, observation_timeout: float,
                  observer=observe_after_one_send):
    """One opt-in early SMP mutation. No post-mutation progress claimed."""
    if not getattr(sul, 'passkey_entry', False) or int(getattr(sul, 'iat', -1)) != 1:
        raise MutationProbeError('wrong_passkey_identity_configuration', 'before_connection')
    if not {'ll_pkts', 'smp_pkts'} <= set(sul.return_handle_layer):
        raise MutationProbeError('missing_receive_handlers', 'before_connection')
    if stage_timeout <= 0 or observation_timeout <= 0:
        raise ValueError('timeouts must be positive')
    if point != select_early_point(point.target, point.round_index):
        raise MutationProbeError('injection_point_not_canonical', 'before_connection')
    trace = {
        'status': 'not_started', 'stage': 'before_connection',
        'mutation_transmission': 'not_attempted', 'driver_send_returned': False,
        'device_observation': 'not_observed', 'prefix_verified_rounds': 0,
        'continuation': 'none_after_mutation',
        'spec_validation': 'not_evaluated', 'fault_classification': 'not_assessed',
        'air_delivery': 'not_proven', 'error_reason': None,
    }
    had_strict = hasattr(sul, 'passkey_strict_receive')
    old_strict = getattr(sul, 'passkey_strict_receive', None)
    had_timeout = hasattr(sul, 'passkey_response_timeout_seconds')
    old_timeout = getattr(sul, 'passkey_response_timeout_seconds', None)
    sul.passkey_strict_receive = True
    sul.passkey_response_timeout_seconds = stage_timeout
    sul.oracle_prefix_exchange_v1 = None
    try:
        trace['stage'] = 'unmutated_prefix'
        replay_passkey_prefix(sul, point.prefix, STAGE31_PREFIX)
        sm = sul.packet_construction.sm
        expected_rounds = (point.round_index - 1) if point.round_index else 0
        trace['prefix_verified_rounds'] = sul.passkey_progress['verified_rounds']
        if (sm.passkey_round != expected_rounds or
                trace['prefix_verified_rounds'] != expected_rounds or
                len(sm.peer_confirm_ok) != expected_rounds or
                not all(x is True for x in sm.peer_confirm_ok)):
            raise MutationProbeError('unverified_rounds_before_injection', 'unmutated_prefix')
        if point.target == 'confirm' and expected_rounds == 0:
            if not isinstance(sm.device_public_key_x, bytes) or len(sm.device_public_key_x) != 32:
                raise MutationProbeError('peer_public_key_not_observed', 'unmutated_prefix')
        if point.target.startswith('public_key') and (
                not isinstance(sm.prsp, (bytes, bytearray)) or len(sm.prsp) != 7):
            raise MutationProbeError('pairing_response_not_observed', 'unmutated_prefix')
        trace['stage'] = 'mutation_construction'
        pkt, details = _make_payload(sul, target=point.target, seed_bytes=seed_bytes)
        trace['packet_verification'] = details
        trace['stage'] = 'mutation_send_attempt'
        trace['mutation_transmission'] = 'attempted'  # BEFORE driver call
        # Capture only the actual serialized Pairing Request, never keys.
        request_capture = None
        if point.target.startswith('request_'):
            from BSFuzz.srcs.Oracle.adapters.campaign_exchange import capture_request
            request_capture = capture_request(pkt, sul)
        from BSFuzz.srcs.Oracle.adapters.campaign_timeline import mark
        mark(sul, 'target', True)
        sul.driver.send(pkt)  # exactly one application-level TX
        trace['driver_send_returned'] = True
        if request_capture is not None:
            trace['oracle_request_v1'] = request_capture
        trace['status'] = 'mutation_send_attempted'
        trace['stage'] = 'post_mutation_observation'
        obs = observer(sul, timeout_seconds=observation_timeout)
        trace['observation'] = obs
        trace['device_observation'] = obs['outcome']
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
        progress = getattr(sul, 'passkey_progress', {})
        trace['prefix_verified_rounds'] = progress.get('verified_rounds', trace['prefix_verified_rounds'])
        trace['prefix_receive_diagnostics'] = list(getattr(sul, 'passkey_reference_rx_stats', []))
        from BSFuzz.srcs.Oracle.adapters.campaign_timeline import finish
        finish(sul, trace)
        prefix_exchange = getattr(sul, 'oracle_prefix_exchange_v1', None)
        if prefix_exchange is not None:
            trace['oracle_prefix_exchange_v1'] = prefix_exchange
        if had_strict:
            sul.passkey_strict_receive = old_strict
        else:
            delattr(sul, 'passkey_strict_receive')
        if had_timeout:
            sul.passkey_response_timeout_seconds = old_timeout
        else:
            delattr(sul, 'passkey_response_timeout_seconds')
    return trace
