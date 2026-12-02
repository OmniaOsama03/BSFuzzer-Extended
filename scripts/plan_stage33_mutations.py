#!/usr/bin/env python3
"""Stage 3.3.1: READ-ONLY inventory and injection-position planner.

No imports of Bluetooth_SUL, drivers, mutation generators, cryptography, or LLMs.
No RF transmission. No mutation is modified, accepted for execution, or excluded
from the eventual evaluation by this planning report.

Usage from repository root:
  python scripts/plan_stage33_mutations.py
  python scripts/plan_stage33_mutations.py --out ~/bsfuzzer_verification/stage33_plans/my_plan
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'config' / 'semfuzz_config.json'
FUZZER = ROOT / 'srcs' / 'Test_Seq_Generation' / 'SemFuzz.py'
FULL_PAIRING = ROOT / 'srcs' / 'Send_Packet' / 'passkey_complete.py'
PREFIX = ROOT / 'srcs' / 'Send_Packet' / 'passkey_prefix.py'
DEVICE = ROOT / 'srcs' / 'Config_File' / 'Esp32' / 'config.py'


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for part in iter(lambda: stream.read(1048576), b''):
            h.update(part)
    return h.hexdigest()


def resolve_config_path(template, provider):
    return Path(template.replace('${PROJECT_ROOT}', str(ROOT)).replace('${model_provider}', provider)).expanduser().resolve()


def expression_list(node):
    if isinstance(node, (ast.List, ast.Tuple)):
        values = [ast.literal_eval(n) for n in node.elts]
        if not all(isinstance(x, str) for x in values):
            raise ValueError('Pairing path contains non-string token')
        return values
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return expression_list(node.left) + expression_list(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        count = ast.literal_eval(node.right)
        if not isinstance(count, int) or not 0 <= count <= 100:
            raise ValueError('Unrecognized path repetition count')
        return expression_list(node.left) * count
    raise ValueError('Unrecognized pairing path expression; abort planning rather than guessing')


def canonical_from_source(source):
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == 'self' and target.attr == 'base_sc_passkey':
                    found.append(expression_list(node.value))
    if len(found) != 1:
        raise ValueError('Expected exactly one literal base_sc_passkey definition in SemFuzz.py')
    path = found[0]
    if (path.count('smp_pairing_confirm_pkt') != 20 or
        path.count('smp_pairing_random_pkt') != 20 or
        path.count('smp_pairing_dhkey_check_pkt') != 1):
        raise ValueError('Passkey canonical path changed: inspect before generating plans')
    return path


def reference_prefix_from_source(source):
    """Read Stage 3.2 reference STAGE31_PREFIX without importing any BLE code."""
    assignments = [node for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'STAGE31_PREFIX' for t in node.targets)]
    if len(assignments) != 1:
        raise ValueError('Cannot locate Stage 3.2 reference prefix uniquely')
    return expression_list(assignments[0].value)


def xml_metadata(path):
    root = ET.parse(path).getroot()
    result = {}
    for packet in root.findall('.//packet'):
        name = packet.get('name')
        if not name:
            continue
        fields = result.setdefault(name, {})
        for field in packet.findall('.//field'):
            fn = field.get('name')
            if fn and fn not in fields:
                el = field.find('field_bit_length')
                fields[fn] = el.text.strip() if el is not None and el.text else None
    return result


def check_width(mutation, metadata):
    if not isinstance(mutation, list) or len(mutation) != 4 or not all(isinstance(x, str) for x in mutation):
        return 'malformed_seed'
    _packet, layer, field, val = mutation
    if layer not in metadata:
        return 'xml_packet_missing'
    if field not in metadata[layer]:
        return 'xml_field_missing'
    try:
        width = int(metadata[layer][field])
        if width <= 0 or width > 65536:
            raise ValueError('Invalid bit length')
    except (ValueError, TypeError):
        return 'xml_invalid_bit_length'
    try:
        payload = bytes.fromhex(val)
    except ValueError:
        return 'value_invalid_hex'
    return 'value_exceeds_xml_width' if int.from_bytes(payload, 'big') > (1 << width) - 1 else 'xml_precheck_ok'


def step_info(path):
    rounds = 0
    positions = []
    for index, token in enumerate(path):
        if token.startswith('ll_'):
            phase = 'link_setup' if index < path.index('smp_pairing_request_pkt') else 'link_layer_after_auth'
            round_index = None
        elif token == 'smp_pairing_request_pkt':
            phase, round_index = 'phase1_negotiation', None
        elif token == 'smp_pairing_public_key_pkt':
            phase, round_index = 'phase2_public_key', None
        elif token == 'smp_pairing_confirm_pkt':
            phase, round_index = 'phase2_passkey_confirm', rounds + 1
        elif token == 'smp_pairing_random_pkt':
            rounds += 1
            phase, round_index = 'phase2_passkey_random', rounds
        elif token == 'smp_pairing_dhkey_check_pkt':
            phase, round_index = 'phase2_dhkey_check', None
        else:
            phase, round_index = 'other', None
        positions.append({'step_index_0_based': index, 'token': token,
                          'phase': phase, 'round_1_based': round_index,
                          'unmutated_prerequisite_tokens': path[:index],
                          'encrypted_state_required': phase == 'link_layer_after_auth'})
    return positions


def make_plan(field_data, state_data, path, metadata):
    positions = step_info(path)
    field_rows = []
    j = 0
    for pos in reversed(positions):
        token = pos['token']
        # This mirrors the currently active field selection loop, including its LL exclusion.
        if 'll_' in token:
            continue
        packet = token.replace('smp_', '')
        if packet not in field_data:
            continue
        for seed_index, mutation in enumerate(field_data[packet], start=1):
            j += 1
            row = {k: v for k, v in pos.items() if k != 'unmutated_prerequisite_tokens'}
            row.update({
                'candidate_index_in_current_field_loop': j,
                'seed_index_1_based': seed_index,
                'selected_packet_key': packet,
                'mutation_unmodified': mutation,
                'seed_label_matches_key': mutation[0] == packet if isinstance(mutation, list) and len(mutation) == 4 else None,
                'xml_precheck': check_width(mutation, metadata),
                'prerequisite_token_count': pos['step_index_0_based'],
                'prerequisite_tokens_sha256': hashlib.sha256(json.dumps(pos['unmutated_prerequisite_tokens']).encode()).hexdigest(),
                'execution_authorized': False,
                'decision_status': 'planning_only_not_approved',
                'stage33_execution_support': 'not_implemented_or_not_verified',
            })
            field_rows.append(row)

    state_rows = []
    for n, item in enumerate(state_data, start=1):
        if not isinstance(item, dict) or not isinstance(item.get('path'), str):
            state_rows.append({'state_seed_index_1_based': n, 'raw_seed_unmodified': item,
                               'mapping_status': 'malformed_requires_review', 'execution_authorized': False})
            continue
        tokens = item['path'].split(',')
        canonical_prefix = tokens == path[:len(tokens)] and len(tokens) <= len(path)
        state_rows.append({
            'state_seed_index_1_based': n, 'packet_name_unmodified': item.get('packet_name'),
            'path_unmodified': item['path'], 'token_count': len(tokens),
            'is_exact_prefix_of_passkey_canonical_path': canonical_prefix,
            'mapping_status': 'requires_manual_semantic_mapping',
            'injection_step_0_based': None, 'execution_authorized': False,
            'reason': 'Existing state sequences do not establish their intended Passkey injection point; never infer one from packet labels.'
        })

    # Inventory is NOT a proposed execution plan. This matters for comparing coverage fairly.
    active = {p['token'].removeprefix('smp_') for p in positions if p['token'].startswith('smp_')}
    unused = [{'packet': packet, 'seed_entries': len(entries),
               'category': ('later_smp_possible_phase3' if packet in
                   {'identity_information_pkt', 'identity_address_information_pkt', 'signing_information_pkt',
                    'encryption_information_pkt', 'master_identification_pkt'} else
                   'link_layer_not_in_active_field_loop' if packet.startswith('ll_') else 'other_not_scheduled'),
               'execution_authorized': False}
              for packet, entries in sorted(field_data.items()) if packet not in active]
    return field_rows, state_rows, unused


def write_jsonl(path, rows):
    with path.open('w', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + '\n')


def run(out=None, xml_override=None):
    cfg = json.loads(CONFIG.read_text(encoding='utf-8'))
    provider = cfg['llm']['model_provider']
    seeds = resolve_config_path(cfg['semfuzz']['field_seed_file_path'], provider)
    states = resolve_config_path(cfg['semfuzz']['state_seed_file_path'], provider)
    xml = (Path(xml_override).expanduser().resolve() if xml_override else
           resolve_config_path(cfg['semfuzz']['xml_file_path'], provider))
    inputs = [CONFIG, FUZZER, FULL_PAIRING, PREFIX, DEVICE, seeds, states, xml]
    for p in inputs:
        if not p.is_file():
            raise FileNotFoundError(f'Required input absent: {p}')
    def input_key(p):
        try:
            return str(p.relative_to(ROOT))
        except ValueError:
            return str(p)  # explicit XML override may be outside repository
    before = {input_key(p): digest(p) for p in inputs}
    path = canonical_from_source(FUZZER.read_text(encoding='utf-8'))
    reference = reference_prefix_from_source(FULL_PAIRING.read_text(encoding='utf-8'))
    if path[:len(reference)] != reference:
        raise ValueError('Stage 3.2 reference prefix differs from fuzz canonical sequence; abort, do not guess')
    fields = json.loads(seeds.read_text(encoding='utf-8'))
    state_data = json.loads(states.read_text(encoding='utf-8'))
    if not isinstance(fields, dict) or not all(isinstance(x, list) for x in fields.values()):
        raise ValueError('Unexpected field seed format')
    if not isinstance(state_data, list):
        raise ValueError('Unexpected state seed format')
    field_rows, state_rows, unused = make_plan(fields, state_data, path, xml_metadata(xml))
    after = {input_key(p): digest(p) for p in inputs}
    if before != after:
        raise RuntimeError('Input changed during read-only planning; abort')
    now = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    dest = (Path(out).expanduser().resolve() if out else
            Path.home() / 'bsfuzzer_verification' / 'stage33_plans' / ('plan_' + now))
    if dest == ROOT or ROOT in dest.parents:
        raise ValueError('Output must be outside the repository')
    dest.mkdir(parents=True, exist_ok=False)
    summary = {
        'schema_version': 1, 'kind': 'stage33_1_read_only_planning_not_execution',
        'generated_utc': now, 'input_sha256': before,
        'xml_selection': 'explicit_cli_override' if xml_override else 'fuzzer_config_default',
        'xml_path_used': str(xml),
        'canonical_steps': len(path), 'reference_prefix_steps': len(reference),
        'canonical_tokens': path,
        'field_occurrences': len(field_rows),
        'unique_field_seed_entries_for_scheduled_packets': sum(len(fields[k]) for k in fields if 'smp_' + k in path),
        'field_by_selected_packet': dict(sorted(Counter(row['selected_packet_key'] for row in field_rows).items())),
        'xml_prechecks': dict(sorted(Counter(row['xml_precheck'] for row in field_rows).items())),
        'state_seed_sequences': len(state_rows),
        'state_exact_canonical_prefixes': sum(bool(x.get('is_exact_prefix_of_passkey_canonical_path')) for x in state_rows),
        'unscheduled_packet_inventory': unused,
        'hard_limits': [
            'No mutations transmitted, transformed, generated, selected, or skipped by this script.',
            'Mapping is diagnostic only; no injection schedule, continuation policy, cryptographic policy, or coverage denominator approved.',
            'XML checks are static metadata checks; not evidence of execution.',
            'State sequences require manual semantic mapping; no automatic insertion point is inferred.',
            'Phase 3 and LL seeds are inventory only; no coverage claim.',
            'The current canonical path ends in LL tokens, not negotiated encrypted Phase 3 SMP distribution.',
            'No security verdict or vulnerability label is generated.',
        ],
    }
    (dest / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    write_jsonl(dest / 'field_positions.jsonl', field_rows)
    write_jsonl(dest / 'state_inventory.jsonl', state_rows)
    print('STAGE 3.3.1 READ-ONLY PLANNING REPORT')
    print(f'Field candidate occurrences: {len(field_rows)}')
    print(f'State sequences awaiting mapping: {len(state_rows)}')
    print(f'Other seed packet types in inventory: {len(unused)}')
    print(f'Report: {dest}')
    print('No BLE transmissions. No changes to mutation values or original files.')
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, help='New, nonexisting report directory outside repository')
    parser.add_argument('--xml', type=Path, help='Explicitly audit this XML metadata (e.g. Stage 2 augmented XML); does NOT edit fuzzer settings')
    args = parser.parse_args()
    run(out=args.out, xml_override=args.xml)


if __name__ == '__main__':
    main()
