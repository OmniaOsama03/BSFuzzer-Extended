"""Explicit logical-event evidence for development traces.

This is an input representation, not an inference or capture mechanism. A producer
must establish roles, negotiated method, logical-message identity and references
independently from the rule verdict. Host TX, frame counts and configured method
must never be converted into these facts by default. The campaign adapter does
not populate this representation. References enable review, not proof of truth.
The events list is chronological within ONE pairing session. An event denotes
a distinct logical message, not an LL retransmission. A round_complete event
requires evidence of the DUT completing that round, not just a packet count.
authentication_stage2 denotes an observed DUT progression checkpoint.
history_complete means complete logical history from session start through
the last listed event; a receive timeout alone never establishes this.
The production evaluator currently allows this representation only on
explicit synthetic traces; real evidence verification is still required.
"""
import re

METHODS = ('sc_passkey', 'sc_just_works', 'sc_numeric_comparison', 'sc_oob', 'legacy')
ROLES = ('initiator', 'responder')
DIRECTIONS = ('initiator_to_responder', 'responder_to_initiator', 'checkpoint')
PACKETS = ('pairing_public_key_pkt', 'pairing_confirm_pkt', 'pairing_random_pkt', 'pairing_dhkey_check_pkt')
CHECKPOINTS = ('round_complete', 'authentication_stage2')
KINDS = PACKETS + CHECKPOINTS


def _ref(value):
    return (isinstance(value, dict) and set(value) == {'artifact_sha256', 'location'}
            and isinstance(value['artifact_sha256'], str)
            and re.fullmatch(r'[0-9a-f]{64}', value['artifact_sha256']) is not None
            and isinstance(value['location'], str) and bool(value['location'].strip()))


def _round(value):
    return type(value) is int and 1 <= value <= 20


def validate_logical_evidence(data):
    """Validate structure and internal consistency, not evidentiary truth."""
    if not isinstance(data, dict):
        return ['logical_evidence must be an object']
    keys = {'session_id', 'dut_role', 'negotiated_method', 'passkey_bits', 'context_ref', 'selected_round',
            'events', 'history_complete', 'history_ref'}
    if set(data) != keys:
        return ['logical_evidence requires exactly the documented fields']
    errors = []
    if not isinstance(data['session_id'], str) or not data['session_id'].strip():
        errors.append('logical_evidence.session_id must be nonempty')
    if data['dut_role'] not in ROLES + (None,) or data['negotiated_method'] not in METHODS + (None,):
        errors.append('logical_evidence invalid role or negotiated method')
    if data['passkey_bits'] is not None and (not _round(data['passkey_bits']) or data['negotiated_method'] != 'sc_passkey'):
        errors.append('logical_evidence passkey bits require negotiated Passkey Entry and an integer 1..20')
    if any(data[key] is not None for key in ('dut_role', 'negotiated_method', 'passkey_bits')) and not _ref(data['context_ref']):
        errors.append('logical_evidence known context requires a source reference')
    elif data['context_ref'] is not None and not _ref(data['context_ref']):
        errors.append('logical_evidence invalid context reference')
    if data['selected_round'] is not None and not _round(data['selected_round']):
        errors.append('logical_evidence invalid selected round')
    if type(data['history_complete']) is not bool:
        errors.append('logical_evidence.history_complete must be boolean')
    if data['history_complete'] is True and not _ref(data['history_ref']):
        errors.append('logical_evidence complete history requires independent source reference')
    elif data['history_ref'] is not None and not _ref(data['history_ref']):
        errors.append('logical_evidence invalid history reference')
    if not isinstance(data['events'], list):
        return errors + ['logical_evidence.events must be a list']
    ids, round_completions, references = set(), set(), set()
    for i, event in enumerate(data['events']):
        p = 'logical_evidence.events[%d]' % i
        if not isinstance(event, dict) or set(event) != {'id', 'kind', 'direction', 'round', 'ref'}:
            errors.append(p + ' invalid event structure'); continue
        ident, kind, direction, rnd = (event[k] for k in ('id', 'kind', 'direction', 'round'))
        if not isinstance(ident, str) or not ident.strip() or ident in ids:
            errors.append(p + ' missing or duplicate logical event id')
        else:
            ids.add(ident)
        if kind not in KINDS or direction not in DIRECTIONS:
            errors.append(p + ' invalid event kind or direction'); continue
        if (kind in CHECKPOINTS) != (direction == 'checkpoint'):
            errors.append(p + ' invalid checkpoint direction')
        if rnd is not None and not _round(rnd):
            errors.append(p + ' invalid round')
        if kind in ('pairing_public_key_pkt', 'pairing_dhkey_check_pkt', 'authentication_stage2') and rnd is not None:
            errors.append(p + ' session event must not have a round')
        if kind == 'round_complete':
            if not _round(rnd) or rnd in round_completions:
                errors.append(p + ' missing or duplicate completed round')
            else:
                round_completions.add(rnd)
        if not _ref(event['ref']):
            errors.append(p + ' invalid source reference')
        else:
            reference = (event['ref']['artifact_sha256'], event['ref']['location'])
            if reference in references:
                errors.append(p + ' duplicate logical event source reference')
            references.add(reference)
    return errors


def condition_errors(kind, body):
    """Strictly validate the three new condition bodies."""
    if kind == 'logical_context':
        if not body or not set(body) <= {'dut_role', 'negotiated_method', 'passkey_bits'}:
            return ['logical_context requires role and/or negotiated method']
        if ('dut_role' in body and body['dut_role'] not in ROLES or
                'negotiated_method' in body and body['negotiated_method'] not in METHODS or
                'passkey_bits' in body and not _round(body['passkey_bits'])):
            return ['logical_context unknown role or method']
    elif kind == 'logical_order':
        if set(body) != {'first', 'second', 'scope'} or body['scope'] not in ('session', 'selected_round', 'jw_exchange', 'sc_stage2_exchange'):
            return ['logical_order requires first, second and valid scope']
        for side in ('first', 'second'):
            selector = body[side]
            if not isinstance(selector, dict) or set(selector) != {'kind', 'direction'}:
                return ['logical_order invalid event selector']
            if selector['kind'] not in PACKETS or selector['direction'] not in DIRECTIONS[:2]:
                return ['logical_order requires directed packet selectors']
            if body['scope'] == 'session' and selector['kind'] != 'pairing_public_key_pkt':
                return ['session-scoped order currently supports public key exchange only']
            if body['scope'] == 'selected_round' and selector['kind'] not in ('pairing_confirm_pkt', 'pairing_random_pkt'):
                return ['round-scoped order requires Confirm or Random']
            if body['scope'] == 'jw_exchange' and selector['kind'] not in ('pairing_public_key_pkt', 'pairing_confirm_pkt', 'pairing_random_pkt'):
                return ['Just Works order requires Public Key, Confirm or Random']
            if body['scope'] == 'sc_stage2_exchange' and selector['kind'] != 'pairing_dhkey_check_pkt':
                return ['Stage 2 order requires DHKey Check']
        if body['first'] == body['second']:
            return ['logical_order selectors must differ']
    elif kind == 'logical_rounds_before_stage2':
        if body != {'required': 20} or type(body.get('required')) is not int:
            return ['logical_rounds_before_stage2 requires integer 20']
    return []


def evaluate_logical(kind, body, ctx):
    # Import lazily to avoid circular imports between expression and schema.
    from .expr import TRUE, FALSE, UNKNOWN
    data = ctx.trace.get('logical_evidence')
    if data is None or validate_logical_evidence(data):
        return UNKNOWN, [], ['independently referenced logical evidence unavailable']
    ev = {'condition': kind, 'session_id': data['session_id'], 'source': ctx.source,
          'context_ref': data['context_ref'], 'dut_role': data['dut_role'],
          'negotiated_method': data['negotiated_method']}
    if kind == 'logical_context':
        values = [data[key] for key in body]
        if any(data[key] is not None and data[key] != want for key, want in body.items()):
            return FALSE, [dict(ev, context_ref=data['context_ref'])], []
        if any(value is None for value in values):
            return UNKNOWN, [], ['negotiated context incomplete']
        return TRUE, [dict(ev, context_ref=data['context_ref'])], []
    events = data['events']
    if kind == 'logical_order':
        # These are new explicit scopes; the existing session and selected-round
        # semantics are unchanged. Neither configured pairing nor host TX proves
        # the required logical context.
        if body['scope'] == 'jw_exchange':
            if data['negotiated_method'] != 'sc_just_works':
                return UNKNOWN, [], ['Just Works logical context not established']
            if any(event['kind'] in ('pairing_confirm_pkt', 'pairing_random_pkt') and
                   event['round'] is not None for event in events):
                return UNKNOWN, [], ['round-tagged messages conflict with Just Works single exchange']
        if body['scope'] == 'sc_stage2_exchange' and data['negotiated_method'] not in ('sc_just_works', 'sc_passkey'):
            return UNKNOWN, [], ['in-scope SC logical context not established']
        rnd = data['selected_round'] if body['scope'] == 'selected_round' else None
        if body['scope'] == 'selected_round' and rnd is None:
            return UNKNOWN, [], ['logical round not selected']
        def matches(selector):
            return [(i, event) for i, event in enumerate(events)
                    if event['round'] == rnd and all(event[k] == v for k, v in selector.items())]
        first, second = matches(body['first']), matches(body['second'])
        if len(second) == 1 and not first and data['history_complete'] is True:
            return FALSE, [dict(ev, events=[second[0][1]], history_ref=data['history_ref'])], []
        if len(first) != 1 or len(second) != 1:
            return UNKNOWN, [], ['logical event identity missing or ambiguous']
        proof = [dict(ev, events=[first[0][1], second[0][1]], history_ref=data['history_ref'])]
        if first[0][0] < second[0][0]:
            return TRUE, proof, []
        if data['history_complete'] is True:
            return FALSE, proof, []
        return UNKNOWN, [], ['reversed observations with incomplete history cannot exclude an earlier predecessor']
    anchors = [i for i, event in enumerate(events) if event['kind'] == 'authentication_stage2']
    if len(anchors) != 1:
        return UNKNOWN, [], ['unique authentication-stage-2 checkpoint unavailable']
    before = [event for event in events[:anchors[0]] if event['kind'] == 'round_complete']
    rounds = [event['round'] for event in before]
    proof = [dict(ev, events=before + [events[anchors[0]]], history_ref=data['history_ref'])]
    if rounds == list(range(1, 21)):
        return TRUE, proof, []
    if data['history_complete'] is True:
        return FALSE, proof, []
    return UNKNOWN, [], ['complete pre-stage-2 logical round history unavailable']
