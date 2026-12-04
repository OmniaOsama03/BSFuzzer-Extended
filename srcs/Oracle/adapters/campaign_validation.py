"""Rule-scoped campaign validation from saved, rechecked evidence.

The generic evaluator is deliberately still gated for caller-supplied campaign
JSON. This adapter reads the source artifacts itself, and only admits the exact
reviewed *execution contracts* for packet fields, complete host RX SMP SDUs,
uniquely associated request/response flags and positive post-failure ordering.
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
from .campaign_exchange import parse_request, parse_post_failure, observed_continuation

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_PATH = ROOT / 'rules' / 'campaign_evidence_contracts.json'
REVIEWED_CONTRACTS_PATH = ROOT / 'rules/reviewed/campaign_evidence_contracts.json'
REVIEWED_RULES_PATH = ROOT / 'rules/reviewed/proposed'
TIMELINE_CONTRACTS_PATH = ROOT / 'rules/reviewed/timeline_evidence_contracts.json'
SC_COMMAND_RULES = {63: 'public_key', 64: 'dhkey_check'}
SC_COMMAND_FACTS = {'scope', 'dut_tx', 'wire_command', 'request_auth', 'response_auth'}
WIRE_FACTS = {'scope', 'wire_command', 'wire_complete', 'dut_tx', 'wire_length', 'wire_notification_type'}
FIELD_RULES = {1: ('pairing_response', 'max_key_size'), 11: ('pairing_response', 'iocap'),
               12: ('pairing_response', 'oob'), 13: ('pairing_failed', 'reason'),
               14: ('pairing_response', 'authentication')}
WIRE_RULES = {75: 'keypress', 76: 'pairing_response', 77: 'pairing_confirm',
              78: 'pairing_random', 79: 'pairing_failed', 80: 'public_key',
              81: 'dhkey_check', 82: 'keypress', 83: 'identity_information',
              84: 'identity_address_information', 85: 'signing_information'}
PACKET_NAMES = {'pairing_response': 'pairing_response_pkt', 'pairing_failed': 'pairing_failed_pkt'}
# Only these new scopes have artifact-backed producers. Keep explicit allowlists.
EXCHANGE_RULES = {48: 'pairing_response', 49: 'pairing_response'}
TERMINAL_RULES = {33: 'pairing_failed'}
EXCHANGE_FACTS = {'scope', 'role', 'response_seen', 'request_initiator_keys',
                  'response_initiator_keys', 'request_responder_keys', 'response_responder_keys'}
TERMINAL_FACTS = {'scope', 'terminal', 'dut_smp_after_failure'}


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=False).encode('utf-8')).hexdigest()


def contract_digest(rule):
    # Include source text and all executable conditions; approval/provenance can
    # be updated without changing the evidence contract. No rule is approved here.
    return canonical_digest({k: v for k, v in rule.items() if k not in ('status', 'review', 'provenance')})


def rule_id(number):
    return 'RULE-R1-%03d' % number


def _contract_map(reviewed=False):
    path = REVIEWED_CONTRACTS_PATH if reviewed else CONTRACTS_PATH
    data = json.loads(path.read_text(encoding='utf-8'))
    need(data.get('format') == 1 and isinstance(data.get('contracts'), dict), 'invalid campaign contracts')
    contracts = data['contracts']
    expected = {rule_id(n): ('field', cmd, field) for n, (cmd, field) in FIELD_RULES.items()}
    expected.update({rule_id(n): ('wire', cmd, None) for n, cmd in WIRE_RULES.items()})
    expected.update({rule_id(n): ('exchange', cmd, None) for n, cmd in EXCHANGE_RULES.items()})
    expected.update({rule_id(n): ('post_failure', cmd, None) for n, cmd in TERMINAL_RULES.items()})
    if reviewed:
        expected.update({rule_id(n): ('sc_command', cmd, None) for n, cmd in SC_COMMAND_RULES.items()})
    need(set(contracts) == set(expected), 'unexpected campaign contract IDs')
    for rid, (kind, command, field) in expected.items():
        entry = contracts[rid]
        keys = {'kind', 'command', 'rule_sha256'} | ({'field'} if field else set())
        need(isinstance(entry, dict) and set(entry) == keys and entry['kind'] == kind and
             entry['command'] == command and entry.get('field') == field and
             isinstance(entry['rule_sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', entry['rule_sha256']),
             'invalid evidence contract: ' + rid)
    return contracts


def _timeline_contract_map():
    from .campaign_timeline import TIMELINE_RULES
    data=json.loads(TIMELINE_CONTRACTS_PATH.read_text(encoding='utf-8'))
    contracts=data.get('contracts')
    need(data.get('format')==1 and isinstance(contracts,dict) and
         set(contracts)=={rule_id(n) for n in TIMELINE_RULES}, 'invalid timeline registry')
    for rid,entry in contracts.items():
        need(isinstance(entry,dict) and set(entry)=={'kind','rule_sha256'} and
             entry['kind']=='timeline' and isinstance(entry['rule_sha256'],str) and
             re.fullmatch(r'[0-9a-f]{64}',entry['rule_sha256']), 'invalid timeline contract: '+rid)
        rule=json.loads((REVIEWED_RULES_PATH/(rid+'.json')).read_text(encoding='utf-8'))
        need(contract_digest(rule)==entry['rule_sha256'],'timeline contract differs from reviewed rule: '+rid)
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



class CampaignExchangeContext(CampaignWireContext):
    """Internal context for the two exact additional evidence scopes."""
    def wire_contract_valid(self):
        facts = self.trace.get('scoped_facts', {}).get('facts', {})
        if self.trace.get('source', {}).get('kind') != 'campaign_probe':
            return False
        scope = facts.get('scope', {}).get('value')
        if scope == 'feature_exchange':
            return set(facts) == EXCHANGE_FACTS
        if scope == 'wire_pdu':
            return set(facts) == SC_COMMAND_FACTS and facts['dut_tx']['value'] is True
        if scope == 'pairing_terminal':
            return (set(facts) == TERMINAL_FACTS and
                    facts['dut_smp_after_failure']['value'] is True)
        return False


def _extra_context(trace, name, facts):
    """Construct only from re-read, independently referenced source records."""
    out = {'trace_format': TRACE_FORMAT, 'source': deepcopy(trace['source']),
           'metadata': {}, 'mutation': None, 'steps': [],
           'scoped_facts': {'occurrence_id': trace['metadata']['probe_sha256'] + ':' + name,
                            'facts': facts}}
    errors = validate_trace(out)
    need(not errors, 'invalid derived exchange context: ' + '; '.join(errors))
    return CampaignExchangeContext(out)


def _fact(value, ref):
    return {'value': value, 'ref': dict(ref)}


def _exchange_entries(report, trace, rule):
    """Compare the only host request with the response in its own RX window.

    Host TX serialization is not RF delivery. The attributed matching response
    is the operational exchange boundary. Ambiguous requests or response
    payloads, capture failures and malformed records never produce a verdict.
    No configured method or expected negotiation result is used as a fact.
    """
    if not _host_attribution(report, trace):
        return [], True
    requests = [s for s in trace['steps'] if s['sent'] == 'pairing_request_pkt']
    if len(requests) != 1:
        return [], True
    step = requests[0]
    envelope = step.get('oracle_request_v1')
    if not envelope or envelope['record'] is None:
        return [], True
    record = envelope['record']
    # The projection has already checked the saved serialized-send hash and,
    # for field cases, the exact original mutated octet. Reparse its bytes.
    request = parse_request(envelope, record['frame_sha256'])
    obs = step['observation']
    capture = obs.get('oracle_rx_v1')
    if not capture or capture['capture_errors']:
        return [], True
    candidates = []
    for i, rx in enumerate(capture['records']):
        parsed = parse_record(rx)
        if parsed['command'] != 'pairing_response':
            continue
        if (not parsed['full_frame_hash_rechecked'] or
                rx['active_access_address'] != record['active_access_address'] or
                not parsed['fields']):
            return [], True
        candidates.append((i, rx, parsed['fields']))
    if not candidates or len({canonical_digest(fields) for _, _, fields in candidates}) != 1:
        return [], True
    loc = ('/steps/%d/oracle_request_v1/record' % step['index']
           if trace['mutation']['kind'] == 'state' else '/oracle_request_v1/record')
    tx_ref = fact_ref(trace, loc)
    entries = []
    for i, rx, response in candidates:
        ref = fact_ref(trace, observation_location(trace, step) + '/oracle_rx_v1/records/%d' % i)
        facts = {k: _fact(v, ref) for k, v in {'scope': 'feature_exchange',
                 'role': 'responder', 'response_seen': True,
                 'response_initiator_keys': response['initiator_key_distribution'],
                 'response_responder_keys': response['responder_key_distribution']}.items()}
        facts.update({k: _fact(request[f], tx_ref) for k, f in
                      [('request_initiator_keys', 'initiator_key_distribution'),
                       ('request_responder_keys', 'responder_key_distribution')]})
        ctx = _extra_context(trace, 'exchange:%d:%d' % (step['index'], i), facts)
        result = _rule_result(rule, ctx)
        result.update(source_ref=ref, request_ref=tx_ref,
                      attribution='host_serialized_request_and_host_attributed_response_not_independent_rf',
                      capture={'request_frame_sha256': record['frame_sha256'],
                               'response_frame_sha256': rx['frame_sha256']})
        entries.append(result)
    return entries, False



def _sc_command_entries(report, trace, rule):
    """Grade observed DUT SC-only commands against uniquely associated flags.

    No inferred actual method, no inferred delivery from host TX, and no verdict
    on absence. The existing request/response correlation is an operational
    host-side exchange boundary, not independent RF confirmation. Restrict to
    a single request, with a uniquely captured response and no intervening
    observed terminal event or ambiguous/missing window. Prefix evidence is
    separately captured from the strict unmutated feature exchange.
    """
    if not _host_attribution(report, trace):
        return [], True
    requests = [s for s in trace['steps'] if s['sent'] == 'pairing_request_pkt']
    prefix = trace['metadata'].get('oracle_prefix_exchange_v1')
    if len(requests) + int(prefix is not None) != 1:
        return [], True
    if prefix is not None:
        envelope = prefix['request']
        request = parse_request(envelope, prefix['serialized_sha256'])
        record = envelope['record']
        if request is None:
            return [], True
        rx = prefix['response']
        parsed = parse_record(rx)
        if parsed['command'] != 'pairing_response' or not parsed['full_frame_hash_rechecked'] or rx['active_access_address'] != record['active_access_address']:
            return [], True
        response = parsed['fields']
        tx_ref = fact_ref(trace, '/oracle_prefix_exchange_v1/request/record')
        response_ref = fact_ref(trace, '/oracle_prefix_exchange_v1/response')
        first_index = -1
        response_index = -1
    else:
        step = requests[0]
        envelope = step.get('oracle_request_v1')
        if not envelope or envelope['record'] is None:
            return [], True
        record = envelope['record']
        request = parse_request(envelope, record['frame_sha256'])
        capture = step['observation'].get('oracle_rx_v1')
        if not capture or capture['capture_errors']:
            return [], True
        responses = [(i, rx, parse_record(rx)) for i, rx in enumerate(capture['records']) if rx['code'] == 2]
        if len(responses) != 1:
            return [], True
        response_index, rx, parsed = responses[0]
        if any(item['code'] in (5, 11) for item in capture['records'][:response_index]):
            return [], True
        if not parsed['full_frame_hash_rechecked'] or rx['active_access_address'] != record['active_access_address']:
            return [], True
        response = parsed['fields']
        first_index = step['index']
        tx_ref = fact_ref(trace, ('/steps/%d/oracle_request_v1/record' % first_index if trace['mutation']['kind'] == 'state' else '/oracle_request_v1/record'))
        response_ref = fact_ref(trace, observation_location(trace, step) + '/oracle_rx_v1/records/%d' % response_index)
    # A capture of malformed flags is still an observation, but an ambiguous
    # feature-exchange response cannot establish its context.
    if not response or request is None:
        return [], True
    command = SC_COMMAND_RULES[int(rule['rule_id'][-3:])]
    entries = []
    for step in trace['steps']:
        if step['index'] < first_index:
            continue
        obs = step['observation']
        capture = obs.get('oracle_rx_v1')
        if not capture or capture['capture_errors']:
            return entries, True
        if any('LL_TERMINATE_IND' in ev.get('layers', []) for ev in obs.get('frame_observations', [])):
            return entries, True
        for i, rx in enumerate(capture['records']):
            if step['index'] == first_index and i <= response_index:
                continue
            if rx['active_access_address'] != record['active_access_address']:
                return entries, True
            parsed = parse_record(rx)
            if parsed['command'] in ('pairing_failed', 'pairing_response', 'security_request'):
                return entries, True
            if parsed['command'] != command:
                continue
            ref = fact_ref(trace, observation_location(trace, step) + '/oracle_rx_v1/records/%d' % i)
            facts = {'scope': _fact('wire_pdu', ref), 'dut_tx': _fact(True, ref),
                     'wire_command': _fact(command, ref),
                     'request_auth': _fact(request['authentication'], tx_ref),
                     'response_auth': _fact(response['authentication'], response_ref)}
            ctx = _extra_context(trace, 'sc_command:%d:%d' % (step['index'], i), facts)
            result = _rule_result(rule, ctx)
            result.update(source_ref=ref, request_ref=tx_ref, response_ref=response_ref,
                          attribution='host_attributed_same_exchange_not_independent_rf',
                          capture={'frame_sha256':rx['frame_sha256'], 'full_frame_hash_rechecked':parsed['full_frame_hash_rechecked']})
            entries.append(result)
    return entries, False


def _terminal_entries(report, trace, rule):
    """One-sided state check; silence and retransmission remain inconclusive."""
    if not _host_attribution(report, trace):
        return [], True
    entries = []
    for step in trace['steps']:
        obs = step['observation']
        follow = obs.get('oracle_post_failure_v1')
        capture = obs.get('oracle_rx_v1')
        if not follow or not capture or capture['capture_errors'] or not capture['records']:
            continue
        if parse_post_failure(follow) is None:
            continue
        failure = capture['records'][-1]
        if (failure['frame_index'] != obs['active_link_frames_received'] - 1 or
                failure['legacy_event_position'] != len(obs['frame_observations']) - 1 or
                not observed_continuation(failure, follow['record'])):
            continue
        base = observation_location(trace, step)
        first_ref = fact_ref(trace, base + '/oracle_rx_v1/records/%d' % (len(capture['records']) - 1))
        later_ref = fact_ref(trace, base + '/oracle_post_failure_v1/record')
        facts = {'scope': _fact('pairing_terminal', first_ref),
                 'terminal': _fact('pairing_failed', first_ref),
                 'dut_smp_after_failure': _fact(True, later_ref)}
        ctx = _extra_context(trace, 'post_failure:%d' % step['index'], facts)
        result = _rule_result(rule, ctx)
        result.update(source_ref=later_ref, preceding_failure_ref=first_ref,
                      attribution='host_attributed_ordered_distinct_sn_not_independent_rf',
                      capture={'failure_frame_sha256': failure['frame_sha256'],
                               'later_frame_sha256': follow['record']['frame_sha256'],
                               'later_frame_full_hash_rechecked': False})
        entries.append(result)
    # Never generate PASS from a bounded passive receive window.
    return entries, True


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
    prefix_diagnostics = []
    legacy = list(_legacy_occurrences(trace, linked))
    for rule in rules:
        rid = rule['rule_id']
        contract = contracts.get(rid)
        if not contract or contract_digest(rule) != contract['rule_sha256']:
            results.append(_inconclusive(rule, 'no reviewed evidence contract for this exact rule'))
            continue
        if contract['kind']=='timeline':
            from .campaign_timeline_eval import evaluate_timeline
            target_entries, reference_entries=evaluate_timeline(report,trace,rule)
            results.append(_aggregate(rule,target_entries,False))
            if reference_entries:
                prefix_diagnostics.append({'rule_id':rid,'occurrences':reference_entries,
                    'evidence_scope':'reference_prefix_only_not_in_target_verdict_counts'})
            continue
        if contract['kind'] in ('exchange', 'post_failure', 'sc_command'):
            producer = {'exchange': _exchange_entries, 'post_failure': _terminal_entries, 'sc_command': _sc_command_entries}[contract['kind']]
            entries, incomplete = producer(report, trace, rule)
            results.append(_aggregate(rule, entries, incomplete))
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
    return {'rule_results': results, 'reference_prefix_rule_results': prefix_diagnostics,
            'capture_windows': capture_windows,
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


def validate_campaign(folder, rules_directory, *, diagnostic=False, reviewed=False, timeline=False):
    """Read artifacts and evaluate the chosen rules without any BLE/LLM calls."""
    report = read_campaign(folder)
    need(not timeline or reviewed,'timeline contracts require reviewed rules')
    contracts = _contract_map(reviewed=reviewed)
    if timeline:
        additions=_timeline_contract_map()
        need(not set(additions)&set(contracts),'duplicate timeline contracts')
        contracts.update(additions)
    if diagnostic:
        rules, ruleset = load_drafts(rules_directory)
    else:
        loaded = load_rules(str(rules_directory))
        need(bool(loaded.admitted) and not loaded.rejected, 'strict approval gate: empty or rejected rules')
        rules, ruleset = loaded.admitted, loaded.ruleset
        if reviewed:
            for rule in rules:
                path = REVIEWED_RULES_PATH / (rule['rule_id'] + '.json')
                need(path.is_file() and contract_digest(rule) == contract_digest(json.loads(path.read_text(encoding='utf-8'))), 'approved rule differs from reviewed draft: ' + rule['rule_id'])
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
            'scope': ('host/dongle-observed scoped fields, exchanges and positive logical ordering; reference prefix separated; not independent RF or full-session verdict' if timeline else 'host-observed packet, exchange, SC command applicability and positive terminal-order evidence only; not independent RF or full-session verdict' if reviewed else 'host-observed packet, exchange and positive terminal-order evidence only; not independent RF or full-session verdict'),
            'campaign': report['campaign'], 'manifest_sha256': report['manifest_sha256'],
            'events_sha256': report['events_sha256'], 'original_manifest_rechecked': report['original_manifest_rechecked'],
            'campaign_counts': report['counts'], 'stopped': report['stopped'],
            'rule_count': len(rules), 'ruleset': ruleset,
            'contract_count': sum(1 for r in rules if r['rule_id'] in contracts and contract_digest(r) == contracts[r['rule_id']]['rule_sha256']),
            'contract_sha256': canonical_digest(contracts), 'verdict_counts': dict(sorted(counts.items())),
            'timeline_contracts_enabled': timeline,
            'timeline_capture_hardware_verified': False,
            'final_experiment_ready': False, 'llm_calls': 0, 'cases': rows}
