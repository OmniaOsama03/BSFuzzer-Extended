"""Focused two-stage development pilot. No automatic approval or BLE execution."""
import hashlib
import json
from pathlib import Path

from . import propose as P
from .llm import LLMError
from .clauses import normalize

# Exact source anchors, not replacement normative text. Blockers describe current
# evidence/predicate limitations, not claims about the Bluetooth specification.
DESIGN = {
    'P01': ('3.5.2', 'The maximum key size shall be in the range 7 to 16 octets.', 'The maximum key size shall be in the range 7 to 16 octets.', None),
    'P02': ('2.3.4', 'The smaller value of the initiating', 'code "Encryption Key Size".', 'Negotiated size and DUT minimum are not established.'),
    'P03': ('3.5.1', 'The SC field is a 1 bit flag.', 'Connections pairing shall be used, otherwise LE Legacy pairing shall be used.', 'Both peers SC bits and actual negotiated procedure are not established.'),
    'P04': ('2.3.5.6.1', 'Pairing is initiated by the initiating device', '(phase 1b)', 'Verified bidirectional event order is unavailable.'),
    'P05': ('2.3.5.6.3', 'Execute 20 times:', 'Figure 2.4:', 'Logical round identity and verified bidirectional ordering are unavailable.'),
    'P06': ('2.3.5.6.3', 'Execute 20 times:', 'Figure 2.4:', 'Logical round identity and verified bidirectional ordering are unavailable.'),
    'P07': ('2.3.5.6.3', 'The user inputs an identical Passkey', 'Authentication Stage 2.', 'Verified distinct rounds and successful stage transition are unavailable.'),
    'P08': ('2.3.5.6.3', 'Execute 20 times:', 'Figure 2.4:', 'Independent mismatch evidence and session termination are unavailable.'),
    'P09': ('3.5.5', 'This is used when there has been a failure', 'Exchange phase.', 'Pairing session boundaries and verified continuation are unavailable.'),
    'P10': ('5.1.3.1', 'The Long Term Key is provided by the Host', 'received for the LL_REJECT_IND or LL_REJECT_EXT_IND PDU from the master.', 'Host LTK availability, pause history and rejection fields are unavailable.'),
}


def prepare(ident, reference, focus):
    clauses = [P.find_clause(v, c) for v, c in P.parse_references(reference)]
    clause_id, start, end, blocker = DESIGN[ident]
    clause = next(c for c in clauses if c['clause'] == clause_id)
    text = normalize(clause['text'])
    start, end = normalize(start), normalize(end)
    if text.count(start) != 1:
        raise ValueError('ambiguous or missing start anchor: ' + ident)
    a = text.index(start)
    b = text.index(end, a) + len(end)
    passage = text[a:b]
    messages = [{'role': 'system', 'content': 'Extract only the targeted requirement from the supplied Bluetooth passage. Return JSON with exactly these nonempty string fields: quote, applicability, required_behavior, violation, missing_evidence. quote must be an exact consecutive substring of FOCUSED PASSAGE. Do not construct executable predicates. Distinguish DUT behavior from tester inputs; preserve exceptions. If unavailable return {"no_rule":"reason"}. Surrounding context is not an alternative target.'},
                {'role': 'user', 'content': json.dumps({'target': focus, 'focused_passage': passage, 'surrounding_context': clauses}, ensure_ascii=False)}]
    return {'pilot_id': ident, 'reference': reference, 'focus': focus, 'passage': passage,
            'clauses': clauses, 'source': clause['source'], 'blocker': blocker,
            'clause_text_sha256': {c['source']: hashlib.sha256(c['text'].encode()).hexdigest() for c in clauses}, 'semantic_messages': messages}


def semantic_errors(draft, passage):
    keys = {'quote', 'applicability', 'required_behavior', 'violation', 'missing_evidence'}
    if not isinstance(draft, dict) or set(draft) != keys or any(not isinstance(v, str) or not v.strip() for v in draft.values()):
        return ['invalid semantic record']
    if normalize(draft['quote']) not in passage:
        return ['quote outside focused passage']
    return []


def _literal(condition):
    if 'not' in condition:
        return (json.dumps(condition['not'], sort_keys=True), False)
    return (json.dumps(condition, sort_keys=True), True)


def logical_errors(rule):
    """Limited direct contradiction checks, not a general satisfiability proof."""
    def conjuncts(c):
        if 'all' in c:
            return [x for child in c['all'] for x in conjuncts(child)]
        return [_literal(c)]
    base = [x for c in rule['preconditions'] + rule['required_events'] for x in conjuncts(c)]
    def conflict(items):
        s = set(items)
        return any((key, not sign) in s for key, sign in s)
    errors = []
    if conflict(base):
        errors.append('contradictory prerequisites')
    for name in ('pass', 'fail'):
        if conflict(base + conjuncts(rule['verdict_conditions'][name])):
            errors.append('unreachable ' + name + ' under direct conjunctive prerequisites')
    return errors


def event_conditions():
    # Deliberately limited to the first recorded response at the mutation step;
    # no claim about other occurrences, complete sessions, or campaign readiness.
    def field(op, value):
        return {'observed_received_field': {'packet': 'pairing_response_pkt', 'field': 'max_key_size',
                'at': 'mutated_step', 'position': 0, 'op': op, 'value': value}}
    return {'pass': {'all': [field('>=', 7), field('<=', 16)]},
            'fail': {'any': [field('<', 7), field('>', 16)]}}


def compile_messages(job, semantic):
    return [{'role': 'system', 'content': P.INSTRUCTIONS + '\nThis pilot supports ONLY a scoped individual observation: first received packet at mutated_step, if it is a Pairing Response. No session-level claim. Use empty preconditions, required_events and observation_requirements. Return the executable rule with the exact verdict conditions supplied, or no_rule if the semantic extraction does not support them. Use the exact supplied spec metadata.'},
            {'role': 'user', 'content': json.dumps({'semantic_record': semantic, 'spec': spec_for(job), 'verdict_conditions': event_conditions(), 'scope': 'first recorded response at mutated step only'}, ensure_ascii=False)}]


def spec_for(job):
    c = next(c for c in job['clauses'] if c['source'] == job['source'])
    return dict(version='5.0', **{k: c[k] for k in ('volume_part', 'clause', 'page', 'source')}, text=job['passage'])


def attempt(job, model, llm, out):
    result = {'pilot_id': job['pilot_id'], 'model': model, 'calls_attempted': 0, 'semantic_messages': job['semantic_messages']}
    def call(messages, key):
        result['calls_attempted'] += 1
        raw = llm(messages, model)
        result[key] = raw
        return json.loads(raw)
    try:
        semantic = call(job['semantic_messages'], 'semantic_raw')
        if isinstance(semantic, dict) and set(semantic) == {'no_rule'}:
            return dict(result, outcome='no_rule', reason=semantic['no_rule'])
        errors = semantic_errors(semantic, job['passage'])
        if errors:
            return dict(result, outcome='rejected', errors=errors)
        result['semantic'] = semantic
        if job['blocker']:
            return dict(result, outcome='no_rule', reason=job['blocker'], gate='current_evidence_capability')
        messages = compile_messages(job, semantic)
        result['compile_messages'] = messages
        draft = call(messages, 'compile_raw')
        if isinstance(draft, dict) and set(draft) == {'no_rule'}:
            return dict(result, outcome='no_rule', reason=draft['no_rule'])
        if not isinstance(draft, dict):
            return dict(result, outcome='rejected', errors=['not a rule object'])
        draft.update(rule_format='0.1', rule_id='RULE-SMP-001', status='pending_review', review={'history': []},
                     provenance={'generated_by': 'openai:' + model, 'pipeline': 'focused-pilot', 'pilot_id': job['pilot_id'], 'clause_text_sha256': job['clause_text_sha256']})
        errors = P.check_proposal(draft, job['clauses'])
        if not errors:
            errors.extend(logical_errors(draft))
            if draft['spec'] != spec_for(job) or draft['verdict_conditions'] != event_conditions() or any(draft[k] != [] for k in ('preconditions', 'required_events', 'observation_requirements')):
                errors.append('draft differs from scoped event contract')
        if errors:
            return dict(result, outcome='rejected', errors=errors)
        (Path(out) / 'proposed' / (draft['rule_id'] + '.json')).write_text(json.dumps(draft, indent=2), encoding='utf-8')
        return dict(result, outcome='proposed', rule_id=draft['rule_id'])
    except LLMError as exc:
        return dict(result, outcome='error', errors=[str(exc)])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        return dict(result, outcome='rejected', errors=[str(exc)])
