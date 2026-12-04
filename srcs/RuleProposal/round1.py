"""Compile and audit the curated Round 1 requirements. No approval, BLE or API calls.

This is a supervised specification-construction path, not the automatic pilot.
The candidate catalogue is the authority for review; the compiler supports only
explicit, narrow contracts. A blocked candidate is NOT an executable rule.
"""
import hashlib
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path

from .clauses import find_clause, normalize
from .focused import logical_errors
from .focused_v3 import contract as previous_contract
from .propose import check_proposal, field_info, known_packets

REPO = Path(__file__).resolve().parents[2]
CATALOGUE = REPO / 'rules' / 'round1' / 'catalogue.json'
FIELD_CONTRACTS = {
    'P01': ('pairing_response_pkt', 'max_key_size', list(range(7, 17)), None),
    'io_enum': ('pairing_response_pkt', 'iocap', list(range(5)), None),
    'oob_enum': ('pairing_response_pkt', 'oob', [0, 1], None),
    'reason_enum': ('pairing_failed_pkt', 'reason', list(range(1, 15)), None),
    'bond_enum': ('pairing_response_pkt', 'authentication', [0, 1], 0x03),
}
TEMPORAL_CONTRACTS = {
    'P04': (None, None), 'P05': (None, None), 'P06': (None, None), 'P07': (None, None),
    'jw_confirm': ('jw_exchange', 'sc_just_works'),
    'jw_random': ('jw_exchange', 'sc_just_works'),
    'dhkey_order': ('sc_stage2_exchange', None),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def clause_digest(clause):
    return sha(normalize(clause['text']).encode('utf-8'))


def field_contract(packet, field, values, mask=None):
    def check(op, value, use_mask=False):
        body = dict(packet=packet, field=field, at='any', position='unique_matching', op=op, value=value)
        if use_mask and mask is not None:
            body['mask'] = mask
        return {'observed_received_field': body}
    # A malformed decoder value outside a one-octet domain is not a transmitted
    # field violation. Require a valid decoded octet before checking its semantics.
    required = [{'all': [check('>=', 0), check('<=', 255)]}]
    passed = check('in', values, use_mask=True)
    return {'preconditions': [], 'required_events': required,
            'observation_requirements': [],
            'verdict_conditions': {'pass': passed, 'fail': {'not': passed}}}


def ordered(first_kind, first_direction, second_kind, second_direction, scope):
    return {'logical_order': {
        'first': {'kind': first_kind, 'direction': first_direction},
        'second': {'kind': second_kind, 'direction': second_direction}, 'scope': scope}}


def condition_contract(name):
    if name in FIELD_CONTRACTS:
        return field_contract(*FIELD_CONTRACTS[name])
    if name in ('P04', 'P05', 'P06', 'P07'):
        return previous_contract(name)
    i2r, r2i = 'initiator_to_responder', 'responder_to_initiator'
    role = {'logical_context': {'dut_role': 'responder'}}
    jw = {'logical_context': {'negotiated_method': 'sc_just_works'}}
    if name == 'jw_confirm':
        pre = [role, jw]
        passed = {'all': [
            ordered('pairing_public_key_pkt', direction, 'pairing_confirm_pkt', r2i, 'jw_exchange')
            for direction in (i2r, r2i)]}
    elif name == 'jw_random':
        pre = [role, jw]
        passed = {'all': [
            ordered('pairing_confirm_pkt', r2i, 'pairing_random_pkt', r2i, 'jw_exchange'),
            ordered('pairing_random_pkt', i2r, 'pairing_random_pkt', r2i, 'jw_exchange')]}
    elif name == 'dhkey_order':
        pre = [role, {'any': [{'logical_context': {'negotiated_method': m}}
                              for m in ('sc_passkey', 'sc_just_works')]}]
        passed = ordered('pairing_dhkey_check_pkt', i2r, 'pairing_dhkey_check_pkt', r2i, 'sc_stage2_exchange')
    else:
        raise ValueError('unsupported Round 1 contract: ' + str(name))
    return {'preconditions': pre, 'required_events': [], 'observation_requirements': [],
            'verdict_conditions': {'pass': passed, 'fail': {'not': passed}}}


def compile_candidate(candidate):
    """Compile a reviewed design draft, never silently generate approval."""
    name = candidate['contract']
    if name == 'blocked':
        raise ValueError('no executable contract: ' + candidate['requirement_id'])
    return {
        'rule_format': '0.1', 'rule_id': candidate['rule_id'],
        'requirement_id': candidate['requirement_id'], 'title': candidate['title'],
        'description': candidate['applicability'] + ' ' + candidate['required_behavior'] +
                       ' This grades the scoped observation, not the entire session.',
        'spec': candidate['spec'], **condition_contract(name),
        'status': 'pending_review', 'review': {'history': []},
        'provenance': {
            'generated_by': 'ChatGPT GPT-6.2 (interactive AI-assisted construction)',
            'generated_on': '2026-12-04', 'pipeline': 'stage42-round1-curated',
            'requirement_id': candidate['requirement_id'],
            'clause_text_sha256': candidate['clause_text_sha256'],
            'pdf_reference': candidate['pdf_reference'],
            'evidence_status': candidate['execution_status'],
            'source_check': 'source anchor checked; independent semantic approval pending',
        },
    }


@lru_cache(maxsize=None)
def get_clause(volume_part, clause):
    return find_clause(volume_part, clause)


def read_catalogue(path=CATALOGUE):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def check_candidate(candidate, packets=None, fields=None):
    """Check identity, source anchor, and (if executable) syntax and condition contract.

    This checks integrity/structure. It is not a proof of semantic compliance.
    """
    errors = []
    spec = candidate['spec']
    clause = get_clause(spec['volume_part'], spec['clause'])
    if (spec['version'] != '5.0' or spec['source'] != clause['source'] or
            str(spec['page']) != str(clause['page'])):
        errors.append('source metadata mismatch')
    if not spec['text'] or normalize(spec['text']) not in normalize(clause['text']):
        errors.append('source anchor not present in cited clause')
    if clause_digest(clause) != candidate['clause_text_sha256']:
        errors.append('clause digest mismatch')
    for key in ('title', 'applicability', 'trigger', 'required_behavior', 'violation', 'required_evidence'):
        if not isinstance(candidate.get(key), str) or not candidate[key].strip():
            errors.append('missing ' + key)
    if candidate.get('status') != 'pending_review':
        errors.append('Round 1 candidate cannot be approved')
    if candidate['contract'] != 'blocked':
        rule = compile_candidate(candidate)
        errors.extend(check_proposal(rule, [clause], packets=packets, fields=fields))
        if not errors:
            errors.extend(logical_errors(rule))
    elif candidate.get('rule_id') is not None:
        errors.append('blocked candidate must not have executable rule id')
    return errors


def verify_catalogue(path=CATALOGUE):
    """Read-only integrity audit of the installed Round 1 package."""
    path = Path(path)
    cat = read_catalogue(path)
    for entry in cat['source_files']:
        file = REPO / entry['path']
        raw = file.read_bytes()
        if entry['hash_mode'] == 'utf8_normalized_newlines':
            raw = file.read_text(encoding='utf-8').encode('utf-8')
        if sha(raw) != entry['sha256']:
            raise ValueError('source file hash mismatch: ' + entry['path'])
    # Re-read actual sources for every audit, even if this process audited before.
    get_clause.cache_clear()
    packets, fields = known_packets(), field_info()
    records = cat['requirements']
    expected_ids, actual_ids = set(), set()
    seen = set()
    contracts = set()
    for candidate in records:
        rid = candidate['requirement_id']
        if rid in seen:
            raise ValueError('duplicate requirement id: ' + rid)
        seen.add(rid)
        errs = check_candidate(candidate, packets, fields)
        if errs:
            raise ValueError(rid + ': ' + '; '.join(errs))
        if candidate['contract'] == 'blocked':
            if not candidate.get('blocked_reason'):
                raise ValueError('missing blocker: ' + rid)
            continue
        rule = compile_candidate(candidate)
        rule_id = rule['rule_id']
        if rule_id in expected_ids:
            raise ValueError('duplicate executable rule id: ' + rule_id)
        signature = json.dumps({k: rule[k] for k in ('preconditions', 'required_events', 'observation_requirements', 'verdict_conditions')}, sort_keys=True)
        if signature in contracts:
            raise ValueError('duplicate executable contract: ' + rule_id)
        contracts.add(signature)
        expected_ids.add(rule_id)
        saved = json.loads((path.parent / 'proposed' / (rule_id + '.json')).read_text(encoding='utf-8'))
        if saved != rule:
            raise ValueError('saved candidate differs from compiler: ' + rule_id)
    for p in (path.parent / 'proposed').glob('*.json'):
        actual_ids.add(p.stem)
    if expected_ids != actual_ids:
        raise ValueError('unexpected or missing proposed executable rule files')
    return {
        'requirements': len(records), 'source_anchors_verified': len(records),
        'executable_drafts': len(expected_ids), 'blocked_requirements': len(records) - len(expected_ids),
        'execution_status': dict(sorted(Counter(c['execution_status'] for c in records).items())),
        'approved': 0, 'semantic_review_complete': False,
        'campaign_evaluation_ready': False, 'llm_calls': 0,
    }
