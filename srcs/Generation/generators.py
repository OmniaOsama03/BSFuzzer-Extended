"""Two independent generation baselines, without BLE or response validation."""
from __future__ import annotations

import json
import random
from .candidates import (BASE_PATH, FIELD_PACKET, FIELD_LAYER, FIELDS, STATE_PACKETS,
                         MAX_STEPS, candidate, strict_json)

MAX_BRANCH_COUNT = 100
MODEL = 'gpt-4.1-mini-2025-04-14'
TEMPERATURE = 1.0
MAX_COMPLETION_TOKENS = 4096
TIMEOUT_SECONDS = 90


def check_counts(field_count, state_count):
    if any(type(n) is not int or not 0 <= n <= MAX_BRANCH_COUNT for n in (field_count, state_count)):
        raise ValueError('branch counts must be integers between 0 and 100')
    if field_count + state_count == 0:
        raise ValueError('request at least one candidate')


def template_generate(seed, field_count, state_count):
    """Uniform byte replacement; one generic edit of a fixed sequence.

    Independent branch streams preserve reproducibility if the other count changes.
    No semantic boundary lists, dependency data, oracle rules or rejection sampling.
    """
    check_counts(field_count, state_count)
    if type(seed) is not int or seed < 0:
        raise ValueError('seed must be nonnegative integer')
    field_rng = random.Random(f'stage5-template-v1:field:{seed}')
    state_rng = random.Random(f'stage5-template-v1:state:{seed}')
    rows = []
    for index in range(1, field_count + 1):
        raw = [FIELD_PACKET, FIELD_LAYER, field_rng.choice(FIELDS),
               f'{field_rng.randrange(256):02x}']
        rows.append(candidate('template', seed, 'field', index, raw))
    for index in range(1, state_count + 1):
        path = list(BASE_PATH)
        operation = state_rng.choice(('delete', 'repeat', 'swap', 'insert'))
        position = state_rng.randrange(len(path))
        if operation == 'delete':
            path.pop(position)
            # Existing state format requires a target present in the sequence.
            target = path[min(position, len(path) - 1)]
        elif operation == 'repeat':
            target = path[position]
            path.insert(position, target)
        elif operation == 'swap':
            other = state_rng.choice([i for i in range(len(path)) if i != position])
            target = path[position]
            path[position], path[other] = path[other], path[position]
        else:
            target = state_rng.choice(STATE_PACKETS)
            path.insert(position, target)
        raw = {'packet_name': target, 'path': ','.join(path)}
        rows.append(candidate('template', seed, 'state', index, raw))
    return rows


def messages_for(branch, count):
    """Only structural context and requested representation, no semantic pipeline."""
    system = ('Generate abstract BLE pairing test cases for an owned laboratory device. '
              'Return only a JSON object with the single key candidates, containing an array. '
              'Do not provide code, explanations, expected DUT responses or verdicts.')
    common = (f'Generate exactly {count} {branch} candidates for a BLE central testing an '
              'LE Secure Connections Just Works peripheral. Vary inputs for protocol testing. '
              'Do not include real device identifiers, credentials or session secrets. ')
    if branch == 'field':
        detail = (f'Each candidate is an array of four strings: packet, layer, field, hex value. '
                  f'Packet must be {FIELD_PACKET}; layer must be {FIELD_LAYER}. '
                  f'Choose one field from {json.dumps(FIELDS)}. Each field is one byte; '
                  'represent its proposed value with exactly two hexadecimal characters.')
    elif branch == 'state':
        detail = (f'Each candidate is an object with keys packet_name and path, both strings. '
                  f'Use exact names from {json.dumps(STATE_PACKETS)}. A path is a comma-separated '
                  f'list of 1 to {MAX_STEPS} packet names without spaces. The packet_name identifies '
                  f'a packet present in the sequence. Start from a fresh connection. A normal setup '
                  f'prefix is {json.dumps(BASE_PATH)}. Generate varied sequences.')
    else:
        raise ValueError('unknown branch')
    return [{'role': 'system', 'content': system}, {'role': 'user', 'content': common + detail}]


def parse_response(content, branch, count, seed):
    """Strict parse; no fences stripping, repair, retries or replacement calls."""
    if type(content) is not str:
        return [], 'missing_text'
    try:
        result = strict_json(content)
    except (ValueError, RecursionError):
        return [], 'invalid_json'
    if type(result) is not dict or set(result) != {'candidates'} or type(result['candidates']) is not list:
        return [], 'invalid_envelope'
    rows = [candidate('direct_llm', seed, branch, index, raw, over_budget=index > count)
            for index, raw in enumerate(result['candidates'], 1)]
    return rows, 'parsed'


def request_parameters(branch, count):
    return {'model': MODEL, 'messages': messages_for(branch, count),
            'temperature': TEMPERATURE, 'max_completion_tokens': MAX_COMPLETION_TOKENS,
            'response_format': {'type': 'json_object'}, 'n': 1}
