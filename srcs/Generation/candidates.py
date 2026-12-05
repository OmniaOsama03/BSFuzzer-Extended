"""Common candidate envelope and static development scope for Stage 5.1.

Static eligibility is NOT authorization to transmit or proof of execution.
No semantic validity check, repair, deduplication or oracle evaluation occurs.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re

from srcs.Send_Packet.passkey_state_probe import (
    KNOWN_LL, PREAUTH_SMP, ENCRYPTION_LL, StateProbeError, validate_path,
)

FORMAT = 'generation-candidate-1'
SCOPE = 'jw_early_development_v1'
PAIRING = 'just_works'
FIELD_PACKET = 'pairing_request_pkt'
FIELD_LAYER = 'SM_Pairing_Request'
# The six payload bytes in the inherited SC field target. No defined ranges,
# extracted dependencies, or expected responses are supplied to generators.
FIELDS = ('iocap', 'oob', 'authentication', 'max_key_size',
          'initiator_key_distribution', 'responder_key_distribution')
BASE_PATH = ('ll_version_ind_pkt', 'll_feature_req_pkt',
             'll_length_req_pkt', 'smp_pairing_request_pkt')
STATE_PACKETS = tuple(sorted((KNOWN_LL - ENCRYPTION_LL) | PREAUTH_SMP))
MAX_STEPS = 20
GENERATORS = ('bsfuzzer', 'direct_llm', 'template')
BRANCHES = ('field', 'state')


def digest(value):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True,
                         separators=(',', ':'), allow_nan=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def strict_json(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError('non-finite JSON number')

    def finite_float(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError('non-finite JSON number')
        return result

    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_constant,
                      parse_float=finite_float)


def catalog():
    return {'scope': SCOPE, 'configured_pairing': PAIRING,
            'field_packet': FIELD_PACKET, 'field_layer': FIELD_LAYER,
            'field_width_bits': {name: 8 for name in FIELDS},
            'base_path': list(BASE_PATH), 'state_packets': list(STATE_PACKETS),
            'max_state_steps': MAX_STEPS,
            'limitations': 'Static early-state screen reused from Stage 3; not verified JW execution. '
                           'Field comparison development scope is six request payload bytes only.'}


def classify(branch, raw, source_key=None):
    """Return status, reason, exact common payload (if representable).

    The original XML width gate is broader than this development scope. In
    particular, leading-zero multi-byte values are not shortened or repaired.
    """
    if branch == 'field':
        if not (type(raw) is list and len(raw) == 4 and
                all(type(value) is str and value for value in raw)):
            return 'rejected', 'malformed_field', None
        packet, layer, field, value = raw
        payload = {'packet': packet, 'layer': layer, 'field': field, 'value_hex': value}
        if source_key is not None and source_key != packet:
            return 'ineligible', 'source_packet_key_mismatch', payload
        if not re.fullmatch(r'(?:[0-9a-fA-F]{2})+', value):
            return 'rejected', 'invalid_hex_encoding', payload
        if packet != FIELD_PACKET or layer != FIELD_LAYER or field not in FIELDS:
            return 'ineligible', 'outside_request_payload_scope', payload
        if len(value) != 2:
            return 'ineligible', 'not_exactly_one_byte', payload
        return 'static_eligible', 'within_development_scope', payload
    if branch == 'state':
        if not (type(raw) is dict and set(raw) == {'packet_name', 'path'} and
                all(type(v) is str and v for v in raw.values())):
            return 'rejected', 'malformed_state', None
        tokens = raw['path'].split(',')
        payload = {'target': raw['packet_name'], 'steps': tokens}
        if any(not re.fullmatch(r'[a-z0-9_]+', token) for token in tokens):
            return 'rejected', 'invalid_state_token_encoding', payload
        if raw['packet_name'] not in tokens:
            return 'ineligible', 'target_not_in_sequence', payload
        try:
            validate_path(raw['path'], max_steps=MAX_STEPS)
        except StateProbeError as exc:
            return 'ineligible', exc.reason, payload
        return 'static_eligible', 'within_development_scope', payload
    raise ValueError('unknown branch')


def candidate(generator, seed, branch, index, raw, *, source_key=None, over_budget=False):
    if generator not in GENERATORS or branch not in BRANCHES:
        raise ValueError('unknown generator or branch')
    if type(seed) is not int or seed < 0 or type(index) is not int or index < 1:
        raise ValueError('invalid seed or occurrence index')
    status, reason, payload = classify(branch, raw, source_key)
    # Keep the classification even when the model exceeds the request allowance.
    case_hash = digest({'pairing': PAIRING, 'branch': branch, 'payload': payload}) if payload is not None else None
    return {'format': FORMAT, 'scope': SCOPE, 'generator': generator,
            'seed': seed, 'pairing': PAIRING, 'branch': branch,
            'candidate_id': f'{generator}:{seed}:{branch}:{index}',
            'occurrence': index, 'source_key': source_key, 'raw': raw,
            'payload': payload, 'case_sha256': case_hash,
            'status': 'over_budget' if over_budget else status,
            'reason': 'beyond_requested_branch_count' if over_budget else reason,
            'static_status': status, 'static_reason': reason,
            'execution_authorized': False}


def import_original(field_path, state_path, seed):
    """Inventory every stored original occurrence, including out-of-scope rows.

    This is not the repeated-position Passkey inventory or a seeded schedule.
    """
    fields = strict_json(Path(field_path).read_text(encoding='utf-8'))
    states = strict_json(Path(state_path).read_text(encoding='utf-8'))
    if not isinstance(fields, dict) or not all(isinstance(v, list) for v in fields.values()):
        raise ValueError('invalid original field inventory')
    if not isinstance(states, list):
        raise ValueError('invalid original state inventory')
    rows = []
    index = 0
    for key, values in fields.items():
        for raw in values:
            index += 1
            rows.append(candidate('bsfuzzer', seed, 'field', index, raw, source_key=key))
    rows.extend(candidate('bsfuzzer', seed, 'state', index, raw)
                for index, raw in enumerate(states, 1))
    return rows


def preview_legacy(rows):
    """Pure conversion for review, not a runnable manifest or live command.

    Preserve spelling, values, path order, duplicate occurrences. Legacy loop
    groups field cases before state cases; scheduling is deferred to Stage 5.4.
    """
    fields, states, field_ids, state_ids, seen_ids = {}, [], [], [], set()
    for row in rows:
        # Recheck raw representation and integrity, not only a supplied status.
        expected = candidate(row['generator'], row['seed'], row['branch'],
                             row['occurrence'], row['raw'], source_key=row['source_key'],
                             over_budget=row['status'] == 'over_budget')
        if row != expected:
            raise ValueError('candidate envelope differs from raw representation')
        if row['candidate_id'] in seen_ids:
            raise ValueError('duplicate occurrence identity')
        seen_ids.add(row['candidate_id'])
        if row['status'] != 'static_eligible':
            continue
        raw = row['raw']
        if row['branch'] == 'field':
            fields.setdefault(raw[0], []).append(raw)
            field_ids.append(row['candidate_id'])
        else:
            states.append({'packet_name': raw['packet_name'], 'path': raw['path']})
            state_ids.append(row['candidate_id'])
    return {'execution_authorized': False, 'field_preview': fields,
            'state_preview': states, 'included_candidate_ids': field_ids + state_ids}


def counts(rows):
    result = {}
    for branch in BRANCHES:
        selected = [row for row in rows if row['branch'] == branch]
        eligible = [row for row in selected if row['status'] == 'static_eligible']
        hashes = [row['case_sha256'] for row in eligible]
        result[branch] = {'proposed': len(selected),
                          'status_counts': dict(Counter(row['status'] for row in selected)),
                          'reason_counts': dict(Counter(row['reason'] for row in selected)),
                          'static_eligible': len(eligible),
                          'duplicate_exact_eligible_occurrences': len(hashes) - len(set(hashes))}
    return result
