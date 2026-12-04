"""Typed, source-referenced observations for one independently delimited occurrence.

This is a development input contract, NOT an adapter or a truth verifier. It is
accepted only for synthetic evidence until a real capture/instrumentation adapter
can establish the observations. Never use expected behaviour as an observation.
No field may encode an oracle verdict. Missing observations are UNKNOWN.
"""
from .logical_evidence import _ref

ENUM = {
    'scope': ('feature_exchange', 'pairing_terminal', 'confirm_check', 'dhkey_check',
              'restart', 'key_use', 'invalid_command', 'security_request',
              'key_distribution', 'identity_validation', 'timer', 'encryption_start',
              'wire_pdu', 'just_works', 'passkey_round', 'stage2', 'repeat_attempt'),
    'method': ('sc_just_works', 'sc_passkey', 'sc_numeric_comparison', 'sc_oob', 'legacy'),
    'role': ('responder', 'initiator'),
    'terminal': ('success', 'pairing_failed', 'aborted', 'continued'),
    'phase': ('feature_exchange', 'authentication1', 'authentication2', 'key_distribution'),
    'll_action': ('reject', 'reject_ext', 'terminate', 'enc_rsp', 'start_enc_req', 'start_enc_rsp', 'other'),
    'link_state': ('connection', 'standby', 'other'),
    'key_command': ('encryption_information', 'master_identification', 'identity_information', 'identity_address_information', 'signing_information'),
    'address_kind': ('public', 'static_random'),
    'timer_event': ('security_request', 'pairing_request', 'smp_queued', 'pairing_complete', 'timeout'),
    'wire_command': ('pairing_response', 'pairing_confirm', 'pairing_random', 'pairing_failed', 'public_key', 'dhkey_check', 'keypress', 'identity_information', 'identity_address_information', 'signing_information', 'security_request', 'encryption_information', 'master_identification'),
    'keypress_method': ('sc_passkey', 'legacy_passkey', 'other'),
}
BOOL = set('dut_sc peer_sc dut_mitm peer_mitm dut_oob peer_oob response_seen pairing_active encryption_active mitm_requested passkey_capable confirm_matches dhkey_matches other_failure excluded_special_case generated_key_encryption encryption_supported after_pause ltk_available enc_req_received prior_ack session_key_calculated initiator_start_rsp_received encrypted host_encryption_event disconnected host_disconnect_event pairing_succeeded same_link new_attempt timer_running timer_reset timer_start timer_expired local_failure_notified dut_smp_after_timeout same_claimant max_wait_reached decay_period_elapsed numeric_display numeric_computation nonce_generated keypress_effect key_distributed phase3_started identity_validated identity_reconnected_with_pairing_ltk distribution_completed dut_tx wire_complete signing_negotiated identity_negotiated sc_enc_key_distributed sc_master_id_distributed pairing_supported prior_pairing_failed invalid_parameters ll_encryption_completed dut_smp_after_failure h7_supported'.split())
OCTET = set('response_auth request_auth response_oob response_iocap response_initiator_keys request_initiator_keys response_responder_keys request_responder_keys failure_reason error_code reject_opcode addr_type wire_notification_type received_opcode'.split())
# Accept observed octets, including noncompliant sizes. Compliance is a rule condition.
KEYSIZE = set()
OCTET.update(('request_max', 'response_max', 'dut_min', 'negotiated_size'))
INTEGER = set('event_first event_second failure_index later_smp_index elapsed_ms waiting_ms previous_wait_ms next_wait_ms timer_elapsed_ms timer_after_ms wire_length dut_nonce_generation_id prior_nonce_generation_id nonce_generation_id previous_nonce_generation_id final_nonce_id stage2_nonce_id'.split())
WIDE = {'generated_key':128, 'used_key':128, 'expected_commitment':128, 'observed_commitment':128, 'ediv':16, 'rand':64}
# Stage 4.4: independent instrumented observations. These are NOT supplied
# by the campaign adapter; the non-synthetic wire gate remains unchanged.
ENUM['scope'] += ('nonce_use', 'reserved_command', 'security_check', 'association_selection', 'key_policy', 'crypto_calculation')
DISTRIBUTION_EVENTS = tuple(role + '_' + cmd for role in ('responder', 'initiator')
                            for cmd in ('identity_information', 'identity_address_information', 'signing_information'))
ENUM.update({'distribution_first': DISTRIBUTION_EVENTS, 'distribution_second': DISTRIBUTION_EVENTS,
             'security_trigger': ('pairing_request', 'encryption_request'),
             'll_state_before': ('connection', 'standby', 'other'),
             'll_state_after': ('connection', 'standby', 'other'),
             'crypto_operation': ('f4_jw', 'f5', 'f6_responder', 'll_session_key', 'll_packet_key'),
             'keypress_action': ('started', 'digit_entered', 'digit_erased', 'cleared', 'completed'),
             })
BOOL.update('scope_complete nonce_use_observed reserved_received same_claimant_failure no_decay security_request_sent request_received non_jw_requested mitm_only_check security_check_result existing_key_mitm key_mitm_checked unexpected_pdu_received encryption_start_active distribution_adjacent distribution_distinct ltk_sc ltk_mitm distributed_sc distributed_mitm keypress_action_occurred pairing_continued encryption_info_sent key_property_insufficient dut_pairing_failed_tx subsequent_encryption'.split())
OCTET.update('security_checked_auth configured_min request_iocap request_oob host_error_code actual_key_size'.split())
INTEGER.update('selected_nonce_generation_id keypress_state_updates keypress_notifications reserved_dispatch_count reserved_response_count growth_factor wait_cap_ms security_check_count existing_key_id security_checked_key_id intervening_ll_actions keypress_notification_count'.split())
WIDE.update({k: 128 for k in ('expected_mackey', 'computed_mackey', 'expected_ltk', 'computed_ltk',
                              'expected_dhkey_check', 'computed_dhkey_check', 'expected_session_key',
                              'computed_session_key', 'session_key_used', 'established_session_key')})
BOOL.update(('special_cases_excluded', 'dut_signing_information_sent'))
KNOWN = set(ENUM) | BOOL | OCTET | KEYSIZE | INTEGER | set(WIDE)


def valid_value(key, value):
    if key in ENUM: return isinstance(value, str) and value in ENUM[key]
    if key in BOOL: return type(value) is bool
    if type(value) is not int: return False
    if key in OCTET: return 0 <= value <= 255
    if key in KEYSIZE: return 7 <= value <= 16
    if key in INTEGER: return 0 <= value < 2**63
    if key in WIDE: return 0 <= value < 2**WIDE[key]
    return False


def validate_scoped_facts(data):
    if not isinstance(data, dict) or set(data) != {'occurrence_id', 'facts'}:
        return ['scoped_facts requires occurrence_id and facts']
    if not isinstance(data['occurrence_id'], str) or not data['occurrence_id'].strip():
        return ['scoped_facts requires nonempty occurrence identity']
    if not isinstance(data['facts'], dict): return ['scoped_facts.facts must be an object']
    errors = []
    for key, record in data['facts'].items():
        if key not in KNOWN or not isinstance(record, dict) or set(record) != {'value', 'ref'}:
            errors.append('invalid scoped fact: ' + str(key)); continue
        if not valid_value(key, record['value']) or not _ref(record['ref']):
            errors.append('invalid value/reference for scoped fact: ' + key)
    # Legacy aliases are retained for historic fixtures, but contradictory
    # aliases cannot enter a single occurrence. Revised drafts use canonical names.
    for a, b in (('dut_min', 'configured_min'), ('excluded_special_case', 'special_cases_excluded')):
        if a in data['facts'] and b in data['facts']:
            first, second = data['facts'][a], data['facts'][b]
            if isinstance(first, dict) and isinstance(second, dict) and first.get('value') != second.get('value'):
                errors.append('contradictory aliases: ' + a + ' / ' + b)
    return errors


OPS = ('eq', 'ne', 'lt', 'le', 'gt', 'ge', 'subset_bits', 'in', 'masked_key')


def operand_errors(operand, depth=0):
    if depth > 5 or not isinstance(operand, dict) or len(operand) != 1:
        return ['invalid operand']
    kind, val = next(iter(operand.items()))
    if kind == 'fact': return [] if isinstance(val, str) and val in KNOWN else ['unknown fact']
    if kind == 'const':
        return [] if type(val) in (bool, int, str) or isinstance(val, list) and all(type(v) in (int,str,bool) for v in val) else ['invalid constant']
    if kind in ('min', 'bitand', 'lowbits', 'mul'):
        if not isinstance(val, list) or len(val) != 2: return ['binary operand required']
        return [e for a in val for e in operand_errors(a, depth+1)]
    return ['unknown operand']


def condition_errors(body):
    if set(body) != {'left', 'op', 'right'} or body.get('op') not in OPS:
        return ['fact_compare requires left, op, right']
    return operand_errors(body['left']) + operand_errors(body['right'])


# A false/zero observation of an event or count is not evidence of absence
# without a complete observation scope. Positive observations need no such claim.
# State predicates such as confirm_matches=false are positive comparison results,
# not absence claims, and intentionally are not in this map.
ABSENCE_VALUES = {
    'dut_smp_after_failure': False, 'dut_smp_after_timeout': False,
    'sc_master_id_distributed': False, 'host_encryption_event': False,
    'local_failure_notified': False, 'dut_pairing_failed_tx': False,
    'encryption_info_sent': False, 'dut_signing_information_sent': False,
    'identity_reconnected_with_pairing_ltk': False, 'other_failure': False,
    'reserved_response_count': 0, 'keypress_state_updates': 0,
    'keypress_notifications': 0,
}


def _resolve(operand, facts):
    kind, val = next(iter(operand.items()))
    if kind == 'const': return val, []
    if kind == 'fact':
        if val not in facts: raise KeyError(val)
        record = facts[val]
        evidence = [{'fact': val, **record}]
        if val in ABSENCE_VALUES and record['value'] == ABSENCE_VALUES[val]:
            complete = facts.get('scope_complete')
            if complete is None or complete['value'] is not True:
                raise ValueError('absence requires complete occurrence: ' + val)
            evidence.append({'fact': 'scope_complete', **complete})
        return record['value'], evidence
    a, e1 = _resolve(val[0], facts); b, e2 = _resolve(val[1], facts)
    if type(a) is not int or type(b) is not int: raise TypeError('numeric operands required')
    if kind == 'lowbits':
        if not 7 <= b <= 16 or not 0 <= a < 2**128: raise ValueError('invalid key size/value')
        return a & ((1 << (8*b))-1), e1+e2
    if kind == 'min': return min(a,b), e1+e2
    if kind == 'mul': return a*b, e1+e2
    return a & b, e1+e2


def evaluate_fact(body, ctx):
    from .expr import TRUE, FALSE, UNKNOWN
    data = ctx.trace.get('scoped_facts')
    if data is None or validate_scoped_facts(data):
        return UNKNOWN, [], ['scoped observations unavailable']
    if ctx.trace.get('source', {}).get('kind') != 'synthetic':
        # The only non-synthetic path is the private, artifact-derived wire
        # context. Generic evaluate() still rejects arbitrary campaign JSON.
        from .adapters.campaign_validation import CampaignWireContext
        if not isinstance(ctx, CampaignWireContext) or not ctx.wire_contract_valid():
            return UNKNOWN, [], ['scoped facts have no real artifact verifier']
    try:
        a, e1 = _resolve(body['left'], data['facts']); b, e2 = _resolve(body['right'], data['facts'])
        op = body['op']
        if op in ('eq','ne'):
            if type(a) is not type(b): raise TypeError('incompatible operand types')
            ok = (a == b) if op == 'eq' else (a != b)
        elif op == 'in':
            if not isinstance(b,list) or not all(type(x) is type(a) for x in b): raise TypeError('incompatible membership')
            ok = a in b
        else:
            if type(a) is not int or type(b) is not int: raise TypeError('numeric operands required')
            if op == 'lt': ok = a < b
            elif op == 'le': ok = a <= b
            elif op == 'gt': ok = a > b
            elif op == 'ge': ok = a >= b
            elif op == 'subset_bits': ok = (a & ~b) == 0
            elif op == 'masked_key':
                if not 7 <= b <= 16: raise ValueError('invalid key size')
                ok = 0 <= a < (1 << (8*b))
            else: raise ValueError('unknown operation')
    except (KeyError, TypeError, ValueError) as exc:
        return UNKNOWN, [], ['scoped comparison unavailable: ' + str(exc)]
    return (TRUE if ok else FALSE), [{'condition':'fact_compare', 'occurrence_id':data['occurrence_id'],
                                     'observations':e1+e2, 'left':a, 'right':b, 'operator':op}], []
