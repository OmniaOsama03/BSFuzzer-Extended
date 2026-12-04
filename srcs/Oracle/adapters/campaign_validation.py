"""Rule-scoped campaign validation from saved, rechecked evidence.

The generic evaluator is deliberately still gated for caller-supplied campaign
JSON. This adapter reads the source artifacts itself, and only admits the exact
reviewed *execution contracts* for packet fields and complete host RX SMP SDUs.
No source label, scenario name, expected packet, planned round, or human verdict
is converted into an observation. Unknown remains unknown. Human approval is
separate from these technical evidence contracts.
"""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from ..evaluator import _rule_result, PASS, FAIL, INCONCLUSIVE, NOT_APPLICABLE
from ..expr import Context
from ..rules import load_rules
from ..schema import TRACE_FORMAT, validate_rule, validate_trace
from .campaign import read_campaign, need
from .campaign_wire import parse_record

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_PATH = ROOT / 'rules' / 'campaign_evidence_contracts.json'
WIRE_FACTS = {'scope', 'wire_command', 'wire_complete', 'dut_tx', 'wire_length', 'wire_notification_type'}
FIELD_RULES = {1: ('pairing_response', 'max_key_size'), 11: ('pairing_response', 'iocap'),
               12: ('pairing_response', 'oob'), 13: ('pairing_failed', 'reason'),
               14: ('pairing_response', 'authentication')}
WIRE_RULES = {75: 'keypress', 76: 'pairing_response', 77: 'pairing_confirm',
              78: 'pairing_random', 79: 'pairing_failed', 80: 'public_key',
              81: 'dhkey_check', 82: 'keypress', 83: 'identity_information',
              84: 'identity_address_information', 85: 'signing_information'}
PACKET_NAMES = {'pairing_response': 'pairing_response_pkt', 'pairing_failed': 'pairing_failed_pkt'}


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=False).encode('utf-8')).hexdigest()


def contract_digest(rule):
    # Include source text and all executable conditions; approval/provenance can
    # be updated without changing the evidence contract. No rule is approved here.
    return canonical_digest({k: v for k, v in rule.items() if k not in ('status', 'review', 'provenance')})


def rule_id(number):
    return 'RULE-R1-%03d' % number


def _contract_map():
    data = json.loads(CONTRACTS_PATH.read_text(encoding='utf-8'))
    need(data.get('format') == 1 and isinstance(data.get('contracts'), dict), 'invalid campaign contracts')
    contracts = data['contracts']
    expected = {rule_id(n): ('field', cmd, field) for n, (cmd, field) in FIELD_RULES.items()}
    expected.update({rule_id(n): ('wire', cmd, None) for n, cmd in WIRE_RULES.items()})
    need(set(contracts) == set(expected), 'unexpected campaign contract IDs')
    for rid, (kind, command, field) in expected.items():
        entry = contracts[rid]
        keys = {'kind', 'command', 'rule_sha256'} | ({'field'} if field else set())
        need(isinstance(entry, dict) and set(entry) == keys and entry['kind'] == kind and
             entry['command'] == command and entry.get('field') == field and
             isinstance(entry['rule_sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', entry['rule_sha256']),
             'invalid evidence contract: ' + rid)
    return contracts


def load_drafts(directory):
    """Explicit diagnostics only; never change status or approval history."""
    rules = []
    seen = set()
    for path in sorted(Path(directory).glob('*.json')):
        rule = json.loads(path.read_text(encoding='utf-8'))
        errors = validate_rule(rule)
        need(not errors, 'invalid draft %s: %s' % (path.name, '; '.join(errors)))
        need(rule['status'] == 'pending_review', 'draft diagnostic requires pending_review: ' + path.name)
        need(rule['rule_id'] not in seen, 'duplicate draft ID: ' + rule['rule_id'])
        seen.add(rule['rule_id'])
        rules.append(rule)
    need(bool(rules), 'empty draft directory')
    return rules, {'sha256': canonical_digest(rules), 'files': sorted(p.name for p in Path(directory).glob('*.json'))}


def fact_ref(trace, location):
    return {'artifact_sha256': trace['metadata']['probe_sha256'], 'location': location}


def observation_location(trace, step):
    if trace['mutation']['kind'] == 'state':
        return '/steps/%d/observation' % step['index']
    if step['index'] == 1:
        return '/observation/after_reference_random_observation'
    return '/observation'


def _host_attribution(report, trace):
    """Operational host-side scope, never independently verified RF direction.

    Require original manifest recheck and independently re-read correlated ESP32
    application bytes, not operator text or a controller cleanup message.
    The record itself must have passed the source/structure parser.
    """
    identity = trace['metadata']['device_identity']
    return (report['original_manifest_rechecked'] is True and
            identity['recorded_identity_correlation'] is True and
            identity['independent_serial_bytes_rechecked'] is True and
            identity['event_kind'] in ('application_connected', 'application_auth_event', 'application_disconnected'))


class CampaignWireContext(Context):
    """Internal adapter context; not constructed by the generic JSON evaluator."""
    def wire_contract_valid(self):
        facts = self.trace.get('scoped_facts', {}).get('facts', {})
        return (self.trace.get('source', {}).get('kind') == 'campaign_probe' and
                set(facts) <= WIRE_FACTS and facts.get('scope', {}).get('value') == 'wire_pdu')


def _occurrence(trace, step, record, parsed, attributed, location):
    """One observed frame; no session/history-complete claim."""
    source = deepcopy(trace['source'])
    ref = fact_ref(trace, location)
    ident = '%s:%s:%s:%s' % (trace['metadata']['probe_sha256'], step['index'], record['frame_index'], 'rx')
    facts = {'scope': 'wire_pdu', 'wire_command': parsed['command'],
             'wire_complete': True, 'wire_length': parsed['length']}
    if attributed:
        # This is a documented *host-attributed DUT response*, not an RF claim.
        facts['dut_tx'] = True
    if 'notification_type' in parsed['fields']:
        facts['wire_notification_type'] = parsed['fields']['notification_type']
    out = {'trace_format': TRACE_FORMAT, 'source': source, 'metadata': {}, 'mutation': None,
           'steps': [], 'scoped_facts': {'occurrence_id': ident,
                                       'facts': {k: {'value': v, 'ref': dict(ref)} for k, v in facts.items()}}}
    if parsed['command'] in PACKET_NAMES:
        packet = PACKET_NAMES[parsed['command']]
        out['steps'] = [{'index': 0, 'sent': step['sent'], 'received': [packet],
                         'observation_complete': False, 'received_details': [
                             {'packet': packet, 'fields': parsed['fields'], 'source': 'campaign_protocol_event',
                              'direction': 'host_rx', 'frame_position': record['frame_index']}]}]
    errors = validate_trace(out)
    need(not errors, 'invalid derived occurrence: ' + '; '.join(errors))
    return out, ref


def _legacy_occurrences(trace, linked):
    # Older logs contain only decoded failure reasons, no raw attribution or
    # complete SDU. Use these solely as explicitly labeled diagnostics.
    for step in trace['steps']:
        for detail in step.get('received_details', []):
            if detail['packet'] != 'pairing_failed_pkt' or (step['index'], detail['frame_position']) in linked:
                continue
            loc = observation_location(trace, step) + '/protocol_events/%d' % detail['frame_position']
            projected = deepcopy(trace)
            projected['steps'] = [{'index': 0, 'sent': step['sent'], 'received': [detail['packet']],
                                   'observation_complete': False, 'received_details': [detail]}]
            projected['mutation'] = None
            yield projected, fact_ref(trace, loc)


def _rule_facts(rule):
    # Dependency inventory for unsupported rules; not a claim that every
    # referenced fact is required in every branch of a compound condition.
    names = set()
    def walk(item):
        if isinstance(item, dict):
            for k, v in item.items():
                if k == 'fact' and isinstance(v, str):
                    names.add(v)
                elif k.startswith('logical_'):
                    names.add(k)
                else:
                    walk(v)
        elif isinstance(item, list):
            for v in item: walk(v)
    walk([rule['preconditions'], rule['required_events'], rule['verdict_conditions']])
    return sorted(names)


def _inconclusive(rule, why, occurrences=None):
    return {'rule_id': rule['rule_id'], 'verdict': INCONCLUSIVE, 'reason': why,
            'occurrences': occurrences or [], 'referenced_facts': _rule_facts(rule)}


def _aggregate(rule, entries, incomplete):
    if not entries:
        return _inconclusive(rule, 'no matching supported observation; absence not proven')
    vals = [x['verdict'] for x in entries]
    if FAIL in vals:
        value, reason = FAIL, 'at least one captured occurrence violates this requirement'
    elif incomplete or INCONCLUSIVE in vals or NOT_APPLICABLE in vals:
        value, reason = INCONCLUSIVE, 'incomplete or undecidable captured occurrences'
    else:
        value, reason = PASS, 'all evaluated matching captured occurrences satisfy this requirement; not whole-session compliance'
    return {'rule_id': rule['rule_id'], 'verdict': value, 'reason': reason,
            'occurrences': entries, 'referenced_facts': _rule_facts(rule)}


def validate_case(report, trace, rules, contracts, diagnostic):
    records = []
    capture_errors = 0
    capture_windows = 0
    missing_windows = 0
    linked = set()
    unmatched_legacy = Counter()
    unmatched_frames = 0
    addresses = set()
    legacy_commands = {'SM_Failed': 'pairing_failed', 'SM_Confirm': 'pairing_confirm',
                       'SM_Random': 'pairing_random', 'SM_DHKey_Check': 'dhkey_check'}
    for step in trace['steps']:
        observation = step['observation']
        if 'oracle_rx_v1' not in observation:
            missing_windows += 1
            for frame in observation.get('frame_observations', []):
                for layer in frame['layers']:
                    if layer in legacy_commands:
                        unmatched_legacy[legacy_commands[layer]] += 1
            continue
        capture_windows += 1
        capture_errors += observation['oracle_rx_v1']['capture_errors']
        unmatched_frames += observation['active_link_frames_received'] - len(observation['oracle_rx_v1']['records'])
        for index, record in enumerate(observation['oracle_rx_v1']['records']):
            parsed = parse_record(record)
            attributed = _host_attribution(report, trace)
            location = observation_location(trace, step) + '/oracle_rx_v1/records/%d' % index
            occurrence, ref = _occurrence(trace, step, record, parsed, attributed, location)
            # Record-level provenance is retained separately from inferred facts.
            evidence_record = {'frame_sha256': record['frame_sha256'],
                               'full_frame_hash_rechecked': parsed['full_frame_hash_rechecked'],
                               'host_receive_elapsed_ns': record['elapsed_ns'],
                               'active_access_address': record['active_access_address']}
            records.append((parsed, occurrence, ref, attributed, evidence_record))
            addresses.add(record['active_access_address'])
            if record['legacy_event_position'] is not None:
                linked.add((step['index'], record['legacy_event_position']))
        for frame in observation.get('frame_observations', []):
            if (step['index'], frame['frame_position']) not in linked:
                for layer in frame['layers']:
                    if layer in legacy_commands:
                        unmatched_legacy[legacy_commands[layer]] += 1
    # The selected source probe uses one connection; multiple active addresses
    # are ambiguous and must not be combined as a single case.
    need(len(addresses) <= 1, 'multiple active access addresses across case')
    results = []
    legacy = list(_legacy_occurrences(trace, linked))
    for rule in rules:
        rid = rule['rule_id']
        contract = contracts.get(rid)
        if not contract or contract_digest(rule) != contract['rule_sha256']:
            results.append(_inconclusive(rule, 'no reviewed evidence contract for this exact rule'))
            continue
        matches = [(p, t, r, a, er) for p, t, r, a, er in records if p['command'] == contract['command']]
        entries = []
        for parsed, occurrence, ref, attributed, evidence_record in matches:
            if not attributed:
                # A host-only observed field is useful in a draft review, but
                # never substitute it for an attributed approved-rule verdict.
                if not diagnostic or contract['kind'] != 'field':
                    entries.append({'verdict': INCONCLUSIVE, 'source_ref': ref,
                                    'notes': ['host attribution gate not established'], 'evidence': [], 'errors': [],
                                    'capture': evidence_record})
                    continue
            result = _rule_result(rule, CampaignWireContext(occurrence))
            result['source_ref'] = ref
            result['capture'] = evidence_record
            result['attribution'] = 'host_attributed_not_independent_rf' if attributed else 'host_only_diagnostic'
            entries.append(result)
        # Do not double-count legacy decoded observations and raw-frame records.
        if diagnostic and rid == rule_id(13):
            for occurrence, ref in legacy:
                result = _rule_result(rule, Context(occurrence))
                result.update(source_ref=ref, attribution='legacy_host_only_diagnostic')
                entries.append(result)
        incomplete = bool(capture_errors or missing_windows or unmatched_legacy[contract['command']])
        # Legacy-only diagnostic concerns recorded reason octets; missing raw
        # windows do not change its *diagnostic* property check.
        if diagnostic and rid == rule_id(13) and not matches and legacy:
            incomplete = False
        results.append(_aggregate(rule, entries, incomplete))
    return {'rule_results': results, 'capture_windows': capture_windows,
            'windows_without_new_capture': missing_windows, 'capture_errors': capture_errors,
            'complete_smp_frame_records': len(records), 'host_attributed_frame_records': sum(a for _, _, _, a, _ in records),
            'active_frames_without_complete_smp_record': unmatched_frames,
            'legacy_decoded_events_without_linked_record': dict(sorted(unmatched_legacy.items())),
            'legacy_failure_reason_records': len(legacy), 'trace_sha256': canonical_digest(trace),
            'device_evidence': trace['metadata']['device_identity'],
            'configured_pairing': trace['metadata']['pairing_type'],
            'negotiated_pairing_method': trace['metadata']['negotiated_pairing_method'],
            'host_checkpoints': trace['metadata']['host_checkpoints'],
            'session_verdict': INCONCLUSIVE, 'session_verdict_reason': 'partial history; only scoped observed requirements evaluated'}


def validate_campaign(folder, rules_directory, *, diagnostic=False):
    """Read artifacts and evaluate the chosen rules without any BLE/LLM calls."""
    report = read_campaign(folder)
    contracts = _contract_map()
    if diagnostic:
        rules, ruleset = load_drafts(rules_directory)
    else:
        loaded = load_rules(str(rules_directory))
        need(bool(loaded.admitted) and not loaded.rejected, 'strict approval gate: empty or rejected rules')
        rules, ruleset = loaded.admitted, loaded.ruleset
    rows = []
    for row in report['cases']:
        item = {k: v for k, v in row.items() if k != 'trace'}
        if row['trace'] is None:
            item.update(session_verdict=INCONCLUSIVE, session_verdict_reason='no completed host projection',
                        rule_results=[_inconclusive(r, 'case not projected') for r in rules])
        else:
            item.update(validate_case(report, row['trace'], rules, contracts, diagnostic))
        rows.append(item)
    counts = Counter(x['verdict'] for row in rows for x in row['rule_results'])
    return {'format': 'campaign-validation-1', 'mode': 'draft_diagnostics' if diagnostic else 'approved_scoped_rules',
            'scope': 'host-observed responses only; not independent RF or full-session verdict',
            'campaign': report['campaign'], 'manifest_sha256': report['manifest_sha256'],
            'events_sha256': report['events_sha256'], 'original_manifest_rechecked': report['original_manifest_rechecked'],
            'campaign_counts': report['counts'], 'stopped': report['stopped'],
            'rule_count': len(rules), 'ruleset': ruleset,
            'contract_count': sum(1 for r in rules if r['rule_id'] in contracts and contract_digest(r) == contracts[r['rule_id']]['rule_sha256']),
            'contract_sha256': canonical_digest(contracts), 'verdict_counts': dict(sorted(counts.items())),
            'final_experiment_ready': False, 'llm_calls': 0, 'cases': rows}
