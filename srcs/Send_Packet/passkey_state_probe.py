"""Opt-in exact-order replay of original early-state mutation sequences.

Always begins at a fresh BLE connection. Never inserts canonical Passkey rounds,
changes seed tokens, derives missing encryption/authentication keys, extends a
seed with a suffix, or claims that a transmitted packet was accepted over RF.
Seeds needing public-key/confirm/random/DHKey crypto or encrypted phases are
refused UP FRONT and preserved in inventory with an explicit reason.
"""
from __future__ import annotations

import hashlib

# No inference that these are valid in a given state: invalid ordering is what
# the original state seeds are intended to exercise. The list governs whether
# the host can construct them without hidden cryptographic prerequisites.
# Explicitly mirror the LL packet names that Bluetooth_SUL knows how to
# construct. A name with an ll_ prefix is NOT sufficient authorization.
KNOWN_LL = frozenset({
    'll_connection_update_ind_pkt', 'll_channel_map_req_pkt',
    'll_terminate_ind_pkt', 'll_enc_req_pkt', 'll_enc_rsp_pkt',
    'll_start_enc_req_pkt', 'll_start_enc_rsp_pkt',
    'll_unknown_rsp_pkt', 'll_feature_req_pkt', 'll_feature_rsp_pkt',
    'll_pause_enc_req_pkt', 'll_pause_enc_rsp_pkt',
    'll_version_ind_pkt', 'll_reject_ind_pkt',
    'll_slave_feature_req_pkt', 'll_connection_param_req_pkt',
    'll_connection_param_rsp_pkt', 'll_reject_ind_ext_pkt',
    'll_ping_req_pkt', 'll_ping_rsp_pkt', 'll_length_req_pkt',
    'll_length_rsp_pkt',
})

PREAUTH_SMP = frozenset({
    'smp_pairing_request_pkt', 'smp_pairing_failed_pkt', 'smp_security_request_pkt',
})
ENCRYPTION_LL = frozenset({
    'll_enc_req_pkt', 'll_enc_rsp_pkt', 'll_start_enc_req_pkt',
    'll_start_enc_rsp_pkt', 'll_pause_enc_req_pkt', 'll_pause_enc_rsp_pkt',
})


class StateProbeError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def validate_path(path, *, max_steps=20):
    """Preflight the ENTIRE original path before creating a BLE connection."""
    if not isinstance(path, str) or not path:
        raise StateProbeError('state_path_not_a_nonempty_string')
    tokens = path.split(',')
    if not isinstance(max_steps, int) or not 1 <= max_steps <= 50:
        raise StateProbeError('max_steps_outside_explicit_limits')
    if len(tokens) > max_steps:
        raise StateProbeError('state_path_exceeds_selected_max_steps')
    for token in tokens:
        if token in ENCRYPTION_LL:
            raise StateProbeError('requires_encrypted_link_state_not_in_original_prefix')
        if token.startswith('smp_'):
            if token not in PREAUTH_SMP:
                raise StateProbeError('requires_unmapped_passkey_crypto_or_phase3_state')
        elif token not in KNOWN_LL:
            raise StateProbeError('unrecognized_original_state_token')
    for i, token in enumerate(tokens[:-1]):
        if token in {'ll_terminate_ind_pkt', 'll_connection_update_ind_pkt',
                     'll_channel_map_req_pkt', 'smp_pairing_failed_pkt'}:
            raise StateProbeError('seed_continues_after_terminating_or_link_changing_control')
    return tuple(tokens)


def execute_state_path(sul, tokens, *, observation_seconds, observer=None,
                       stop_on_inconclusive=True):
    """Send EXACT original sequence from fresh link; record each step separately.

    No implicit key exchange, no application retries and no synthetic mutation.
    A negative peer response or LL termination halts the seed before the next
    step. No later valid/authenticated state is inferred from silence.
    """
    from scapy.compat import raw
    if observer is None:
        from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import observe_after_one_send
        observer = observe_after_one_send
    if not (getattr(sul, 'passkey_entry', False) and int(getattr(sul, 'iat', -1)) == 1):
        raise StateProbeError('requires_reviewed_sc_passkey_static_random_central')
    checked = validate_path(','.join(tokens), max_steps=max(1, len(tokens)))
    if observation_seconds <= 0 or observation_seconds > 30:
        raise StateProbeError('observation_seconds_outside_limit')
    result = {
        'kind': 'original_state_seed_fresh_connection_exact_path',
        'status': 'not_started', 'stop_reason': None,
        'original_tokens': list(checked), 'sent_step_count': 0,
        'steps': [], 'unsent_suffix': [], 'no_authentication_claim': True,
        'air_delivery': 'not_proven', 'spec_validation': 'not_evaluated',
        'fault_classification': 'not_assessed',
        'stop_on_inconclusive_state': bool(stop_on_inconclusive),
        'no_canonical_prefix_or_suffix_inserted': True,
        'no_cryptographic_repair_or_computation_for_mutations': True,
    }
    try:
        sul.pre()  # setup connection; no canonical pairing prefix
        pc = sul.packet_construction
        if pc.encrypted or pc.ll_enc.ll_encryption:
            raise StateProbeError('fresh_link_is_unexpectedly_encrypted')
        from BSFuzz.srcs.Oracle.adapters.campaign_timeline import begin, mark
        begin(sul)
        mark(sul, 'target', True)
        result['status'] = 'connected' 
        for i, token in enumerate(checked):
            name = token.removeprefix('smp_')
            pkt = sul.get_packet(name)
            if pkt is None or isinstance(pkt, list):
                raise StateProbeError('original_token_not_constructible_as_one_packet')
            if token.startswith('smp_') and not pkt.haslayer('SM_Hdr'):
                raise StateProbeError('constructed_packet_not_smp')
            if token.startswith('ll_') and not pkt.haslayer('BTLE_CTRL'):
                raise StateProbeError('constructed_packet_not_ll_control')
            if pc.encrypted or pc.ll_enc.ll_encryption:
                raise StateProbeError('unexpected_encryption_during_early_state_seed')
            wire = raw(pkt)
            if not isinstance(wire, bytes) or not wire:
                raise StateProbeError('empty_serialized_packet')
            event = {'token_index': i, 'original_token': token,
                     'serialized_sha256': hashlib.sha256(wire).hexdigest(),
                     'driver_send_attempted': True, 'driver_send_returned': False}
            result['steps'].append(event)  # preserve partial evidence on error
            request_capture = None
            if name == 'pairing_request_pkt':
                from BSFuzz.srcs.Oracle.adapters.campaign_exchange import capture_request
                request_capture = capture_request(pkt, sul)
            sul.driver.send(pkt)  # ONE driver.send, no automatic retransmits
            event['driver_send_returned'] = True
            if request_capture is not None:
                event['oracle_request_v1'] = request_capture
            result['sent_step_count'] += 1
            obs = observer(sul, timeout_seconds=observation_seconds)
            event['observation'] = obs
            outcome = str(obs.get('outcome', 'observation_unknown'))
            if outcome in ('peer_pairing_failed_observed', 'peer_disconnected_observed') or (
                'terminated' in outcome or 'disconnected' in outcome):
                # A peer rejection AFTER the LAST original token is a normal
                # device observation, NOT a mutation-execution failure. If the
                # original seed still has unsent tokens, stop with an explicitly
                # incomplete path instead of pretending the suffix was sent.
                result['status'] = ('all_original_tokens_sent_host_only'
                                    if i == len(checked) - 1 else
                                    'stopped_on_peer_termination_or_pairing_failure')
                result['stop_reason'] = outcome
                break
            if stop_on_inconclusive and i < len(checked) - 1 and outcome in (
                'matching_link_traffic_only_no_definitive_verdict',
                'no_matching_link_response_observed'):
                result['status'] = 'stopped_on_uncertain_link_state'
                result['stop_reason'] = outcome
                break
        else:
            result['status'] = 'all_original_tokens_sent_host_only'
    except Exception as exc:
        result['status'] = 'not_completed'
        result['stop_reason'] = getattr(exc, 'reason', type(exc).__name__)
    from BSFuzz.srcs.Oracle.adapters.campaign_timeline import finish
    finish(sul, result)
    result['unsent_suffix'] = list(checked[result['sent_step_count']:])
    return result
