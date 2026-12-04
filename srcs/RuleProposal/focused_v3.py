"""Third development pilot: explicit trigger semantics and scoped logical evidence.

The figure annotation and executable contracts are manually designed, AI-assisted
review artifacts, not independent human approval. The LLM still generates the
semantic interpretation and executable draft. Only five narrow contracts are
available. Four require independently referenced logical evidence that the
current campaign adapter DOES NOT capture. Five other targets remain blocked.
"""
import hashlib
import json
from pathlib import Path

from . import focused as F
from . import propose as P
from .clauses import normalize
from .llm import LLMError

PDF = Path(P.REPO) / 'data' / 'Core_v5.0_SMP.pdf'
PDF_SHA256 = '9fcc02f6cdcb3ecf3626888b9b5266912f2c3d18ceba1a0d8f0a843ee9a29fd8'
# Transcription of arrows and decision points visually inspected on PDF page 33
# (printed page 2321), not a verbatim prose quotation. Do not use it as spec.text.
FIGURE = {
    'version': '5.0', 'volume_part': 'Vol 3, Part H', 'clause': '2.3.5.6.3',
    'figure': '2.4', 'printed_page': 2321, 'pdf_page_1_based': 33,
    'pdf_path': 'data/Core_v5.0_SMP.pdf', 'pdf_sha256': PDF_SHA256,
    'annotation_kind': 'AI-assisted visual transcription; pending independent review',
    'roles': {'A': 'initiator', 'B': 'responder'},
    'directed_messages_in_each_round': [
        {'step': 5, 'symbol': 'Cai', 'event': 'initiator_confirm', 'sender': 'A', 'receiver': 'B'},
        {'step': 6, 'symbol': 'Cbi', 'event': 'responder_confirm', 'sender': 'B', 'receiver': 'A'},
        {'step': 7, 'symbol': 'Nai', 'event': 'initiator_random', 'sender': 'A', 'receiver': 'B'},
        {'step': 8, 'symbol': 'Nbi', 'event': 'responder_random', 'sender': 'B', 'receiver': 'A'},
    ],
    'decisions': ['B checks the initiator commitment after step 7 and before step 8; failure aborts.',
                  'A checks the responder commitment after step 8; failure aborts.'],
    'repetition': '20 rounds in the six-digit Passkey example. Each round selects fresh nonces.',
}
# Structured semantic facts for the five currently representable NARROW scopes.
# Comparison with these reviewed design contracts is not independent semantic
# accuracy measurement; retain the raw output for separate review.
FACTS = {
    'P01': {'kind': 'range', 'field': 'max_key_size', 'minimum': 7, 'maximum': 16},
    'P04': {'kind': 'precedes', 'predecessors': ['initiator_public_key'], 'dut_event': 'responder_public_key', 'scope': 'session'},
    'P05': {'kind': 'precedes', 'predecessors': ['initiator_confirm'], 'dut_event': 'responder_confirm', 'scope': 'selected_round'},
    'P06': {'kind': 'precedes', 'predecessors': ['responder_confirm', 'initiator_random'], 'dut_event': 'responder_random', 'scope': 'selected_round'},
    'P07': {'kind': 'round_progression', 'completed_rounds': 20, 'before': 'authentication_stage2'},
}
FOCUS = {
    'P01': 'One actually observed DUT Pairing Response field. Do not confuse it with the negotiated size or tester request.',
    'P02': 'The negotiated-size condition is the trigger. The violation concerns the DUT response to that condition.',
    'P03': 'Distinguish advertised support from the observed negotiated procedure.',
    'P04': 'Only the responder public-key transmission relative to the initiator public-key message in the same session; do not infer absence or delivery.',
    'P05': 'Only the responder Confirm transmission relative to the initiator Confirm in the same round. Not cryptographic value verification.',
    'P06': 'Only the responder Random transmission relative to the earlier responder Confirm and initiator Random in the same round. Not nonce freshness.',
    'P07': 'Six-digit Passkey; progression into Authentication Stage 2 is the trigger. An aborted attempt is not a violation merely because it has fewer rounds.',
    'P08': 'A separately established failed Confirm verification is the trigger; the DUT action after that trigger determines compliance.',
    'P09': 'A subsequent pairing attempt is optional; distinguish ending the current procedure from the conditional restart requirement.',
    'P10': 'Initial encryption start only, not the procedure after an encryption pause. Preserve both allowed rejection forms.',
}
FACT_FIELDS = {'P01': ['kind', 'field', 'minimum', 'maximum'],
               'P04': ['kind', 'predecessors', 'dut_event', 'scope'],
               'P05': ['kind', 'predecessors', 'dut_event', 'scope'],
               'P06': ['kind', 'predecessors', 'dut_event', 'scope'],
               'P07': ['kind', 'completed_rounds', 'before']}
STRINGS = {'quote', 'applicability', 'trigger', 'required_behavior', 'violation', 'missing_evidence'}
LISTS = {'permitted_alternatives', 'required_evidence'}


def prepare(ident, reference, focus):
    job = F.prepare(ident, reference, focus)
    if ident in ('P05', 'P06', 'P07', 'P08'):
        if hashlib.sha256(PDF.read_bytes()).hexdigest() != PDF_SHA256:
            raise ValueError('SMP PDF differs from reviewed Figure 2.4 source')
        job['diagram_context'] = FIGURE
    job['scope_note'] = FOCUS[ident]
    job['contract_available'] = ident in FACTS
    job['evidence_available'] = 'observed_field_subset' if ident == 'P01' else 'not_established_in_current_campaigns'
    job['semantic_messages'] = [
        {'role': 'system', 'content': (
            'Extract only the specified requirement. Return a JSON object with exactly '
            'quote, applicability, trigger, required_behavior, violation, missing_evidence '
            '(nonempty strings), permitted_alternatives and required_evidence (lists of '
            'nonempty strings; required_evidence must not be empty), and structured_facts '
            '(object or null). The trigger is an independently established event/condition, '
            'not the DUT violation. The violation describes prohibited DUT behavior AFTER '
            'the trigger. Required behavior must allow all permitted alternatives and '
            'exceptions. An invalid tester input is not itself a DUT violation. Missing '
            'observations are not confirmed absence. Do not require success after a permitted '
            'abort. Quote an exact substring of the focused passage, not the annotation. '
            'Use an empty JSON array [] for permitted_alternatives when no alternatives are identified; never an empty string. This does not prove the absence of alternatives. '
            'Use the diagram annotation for arrow direction, order and repetition when present; '
            'it is an AI-assisted transcription, not a verbatim quote. If the requirement '
            'cannot be interpreted faithfully, return {"no_rule":"reason"}. For structured_facts, '
            'use exactly the requested keys; for a range use integer bounds; for precedes '
            'use a list of predecessor event identifiers, one DUT event, and session or '
            'selected_round scope; for round_progression use an integer round count and '
            'a checkpoint. Do not construct executable predicates in this step.')},
        {'role': 'user', 'content': json.dumps({
            'target': focus, 'scope_note': FOCUS[ident], 'focused_passage': job['passage'],
            'surrounding_context': job['clauses'], 'diagram_annotation': job.get('diagram_context'),
            'structured_fact_keys': FACT_FIELDS.get(ident),
            'event_vocabulary': ['initiator_public_key', 'responder_public_key', 'initiator_confirm',
                                 'responder_confirm', 'initiator_random', 'responder_random',
                                 'authentication_stage2'],
            'fact_instruction': 'If no structured_fact_keys are supplied, use null. Otherwise infer the values from the sources and target.'
        }, ensure_ascii=False)}]
    return job


def semantic_errors(draft, job):
    if not isinstance(draft, dict) or set(draft) != STRINGS | LISTS | {'structured_facts'}:
        return ['invalid semantic record keys']
    errors = []
    for key in STRINGS:
        if not isinstance(draft[key], str) or not draft[key].strip() or draft[key].strip().lower().startswith('no_rule'):
            errors.append('invalid semantic text: ' + key)
    for key in LISTS:
        value = draft[key]
        if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
            errors.append('invalid semantic list: ' + key)
    if not draft['required_evidence']:
        errors.append('required evidence must be explicit')
    if errors:
        return errors
    if normalize(draft['quote']) not in job['passage']:
        errors.append('quote outside focused passage')
    if normalize(draft['trigger']).lower() == normalize(draft['violation']).lower():
        errors.append('trigger equals DUT violation')
    if normalize(draft['required_behavior']).lower() == normalize(draft['violation']).lower():
        errors.append('required behavior equals DUT violation')
    expected = FACTS.get(job['pilot_id'])
    # Strict JSON comparison rejects booleans or floats masquerading as integers.
    actual = draft['structured_facts']
    if isinstance(actual, dict) and isinstance(actual.get('predecessors'), list) and all(isinstance(x, str) for x in actual['predecessors']):
        actual = dict(actual, predecessors=sorted(actual['predecessors']))
        if expected is not None and 'predecessors' in expected:
            expected = dict(expected, predecessors=sorted(expected['predecessors']))
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        errors.append('structured facts do not match reviewed scoped design')
    return errors


def contract(ident):
    """Executable contracts scoped to exactly the stated observations, not entire sessions."""
    preconditions = []
    if ident == 'P01':
        def field(op, value):
            return {'observed_received_field': {'packet': 'pairing_response_pkt', 'field': 'max_key_size',
                    'at': 'any', 'position': 'unique_matching', 'op': op, 'value': value}}
        passed = {'all': [field('>=', 7), field('<=', 16)]}
        failed = {'any': [field('<', 7), field('>', 16)]}
    elif ident in ('P04', 'P05', 'P06'):
        preconditions = [{'logical_context': {'dut_role': 'responder'}}]
        methods = ['sc_passkey', 'sc_just_works', 'sc_numeric_comparison', 'sc_oob'] if ident == 'P04' else ['sc_passkey']
        preconditions += [{'any': [{'logical_context': {'negotiated_method': method}} for method in methods]}]
        facts = FACTS[ident]
        def selector(name):
            role, packet = name.split('_', 1)
            return {'kind': 'pairing_' + packet + '_pkt', 'direction': 'initiator_to_responder' if role == 'initiator' else 'responder_to_initiator'}
        orders = [{'logical_order': {'first': selector(event), 'second': selector(facts['dut_event']),
                                    'scope': facts['scope']}} for event in facts['predecessors']]
        passed = orders[0] if len(orders) == 1 else {'all': orders}
        failed = {'not': passed}
    elif ident == 'P07':
        preconditions = [{'logical_context': {'dut_role': 'responder', 'negotiated_method': 'sc_passkey', 'passkey_bits': 20}}]
        passed = {'logical_rounds_before_stage2': {'required': 20}}
        failed = {'not': passed}
    else:
        raise ValueError('no reviewed executable contract for ' + ident)
    return {'preconditions': preconditions, 'required_events': [], 'observation_requirements': [],
            'verdict_conditions': {'pass': passed, 'fail': failed}}


def compile_messages(job, semantic):
    return [{'role': 'system', 'content': P.INSTRUCTIONS + (
        '\nUse the supplied reviewed scoped condition contract exactly, including logical_context, '
        'logical_order and logical_rounds_before_stage2 when present. These new predicates consume '
        'independently referenced logical-event annotations, not host TX or configured method. '
        'For diagram-derived requirements, the reviewed figure annotation supplements the exact '
        'text citation. The scope concerns a single observed DUT event, or progression checkpoint; '
        'do not claim full session compliance. If the semantic record does not support the contract, '
        'return no_rule. Do not add any other condition.')},
        {'role': 'user', 'content': json.dumps({'target': job['focus'], 'scope': job['scope_note'],
            'semantic_record': semantic, 'spec': F.spec_for(job), 'condition_contract': contract(job['pilot_id']),
            'diagram_annotation': job.get('diagram_context')}, ensure_ascii=False)}]


def attempt(job, model, llm, out):
    ident = job['pilot_id']
    result = {'pilot_id': ident, 'model': model, 'calls_attempted': 0, 'semantic_messages': job['semantic_messages']}
    def call(messages, key):
        result['calls_attempted'] += 1
        raw = llm(messages, model)
        result[key] = raw
        return json.loads(raw)
    def abstains(value):
        return isinstance(value, dict) and set(value) == {'no_rule'} and isinstance(value['no_rule'], str) and bool(value['no_rule'].strip())
    try:
        semantic = call(job['semantic_messages'], 'semantic_raw')
        if abstains(semantic):
            return dict(result, outcome='no_rule', reason=semantic['no_rule'], gate='semantic_abstention')
        # Preserve raw generation in semantic_raw. Normalize only the exact
        # observed formatting defect from the third pilot; never coerce nonempty
        # strings or treat an empty array as proof that no exceptions exist.
        if isinstance(semantic, dict) and semantic.get('permitted_alternatives') == '':
            semantic = dict(semantic, permitted_alternatives=[])
            result['format_normalization'] = 'permitted_alternatives: empty string to empty array; alternatives still require review'
        errors = semantic_errors(semantic, job)
        if errors:
            return dict(result, outcome='rejected', errors=errors, gate='semantic_checks')
        result['semantic'] = semantic
        if not job['contract_available']:
            return dict(result, outcome='no_rule', reason=job['blocker'], gate='no_reviewed_executable_contract')
        messages = compile_messages(job, semantic)
        result['compile_messages'] = messages
        draft = call(messages, 'compile_raw')
        if abstains(draft):
            return dict(result, outcome='no_rule', reason=draft['no_rule'], gate='compile_abstention')
        if not isinstance(draft, dict):
            return dict(result, outcome='rejected', errors=['not a rule object'], gate='compile_checks')
        # Stable target IDs in a separate pilot namespace, not a global allocator.
        rule_id = 'RULE-SMP-%03d' % (100 + int(ident[1:]))
        draft.update(rule_format='0.1', rule_id=rule_id, requirement_id='REQ-V5-SMP-' + ident,
                     status='pending_review', review={'history': []},
                     provenance={'generated_by': 'openai:' + model, 'pipeline': 'focused-v3-scoped-contract',
                                 'pilot_id': ident, 'clause_text_sha256': job['clause_text_sha256'],
                                 'diagram_annotation': job.get('diagram_context'),
                                 'evidence_available': job['evidence_available'],
                                 'condition_contract_origin': 'AI-assisted reviewed design; pending human review'})
        errors = P.check_proposal(draft, job['clauses'])
        if not errors:
            errors.extend(F.logical_errors(draft))
            if draft['spec'] != F.spec_for(job) or any(draft[k] != v for k, v in contract(ident).items()):
                errors.append('draft differs from reviewed scoped condition contract')
        if errors:
            return dict(result, outcome='rejected', errors=errors, gate='compile_checks')
        path = Path(out) / 'proposed' / (rule_id + '.json')
        with path.open('x', encoding='utf-8') as handle:
            json.dump(draft, handle, indent=2, ensure_ascii=False)
        return dict(result, outcome='proposed', rule_id=rule_id, evidence_available=job['evidence_available'])
    except LLMError as exc:
        return dict(result, outcome='error', errors=[str(exc)])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        return dict(result, outcome='rejected', errors=[str(exc)])
