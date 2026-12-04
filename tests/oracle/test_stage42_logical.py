"""Synthetic development checks; no fabricated hardware or approved spec claims."""
import copy
import pytest
from Oracle.expr import Context, evaluate_condition, TRUE, FALSE, UNKNOWN
from Oracle.schema import validate_trace, validate_condition
from Oracle.evaluator import evaluate
from RuleProposal.focused_v3 import contract


def ref(location):
    return {'artifact_sha256': 'a' * 64, 'location': location}


def event(ident, kind, direction, rnd=None):
    return {'id': ident, 'kind': kind, 'direction': direction, 'round': rnd, 'ref': ref(ident)}


def logical(events, complete=False, role='responder', method='sc_passkey', selected_round=1):
    return {'session_id': 'synthetic-session', 'dut_role': role, 'negotiated_method': method,
            'passkey_bits': 20 if method == 'sc_passkey' else None,
            'context_ref': ref('context'), 'selected_round': selected_round,
            'events': events, 'history_complete': complete,
            'history_ref': ref('history') if complete else None}


def trace_with(make_trace, events, **kwargs):
    trace = make_trace()
    trace['logical_evidence'] = logical(events, **kwargs)
    assert not validate_trace(trace)
    return trace


def rule_for(make_rule, ident):
    # Approved status here is a synthetic unit-test fixture, not human approval.
    return make_rule(**contract(ident))


def confirm_pair():
    return [event('a1', 'pairing_confirm_pkt', 'initiator_to_responder', 1),
            event('b1', 'pairing_confirm_pkt', 'responder_to_initiator', 1)]


@pytest.mark.parametrize('field_value,expected', [(7,'PASS'), (16,'PASS'), (6,'FAIL'), (17,'FAIL'), (None,'INCONCLUSIVE')])
def test_unique_matching_response_across_steps(make_trace, make_rule, field_value, expected):
    trace = make_trace(received_lists=[['ll_version_ind_pkt'], ['ll_feature_rsp_pkt', 'pairing_response_pkt']])
    trace['steps'][1]['received_details'] = [
        {'packet':'ll_feature_rsp_pkt','fields':{},'source':'fuzz_result'},
        {'packet':'pairing_response_pkt','fields':{} if field_value is None else {'max_key_size':field_value},'source':'fuzz_result'}]
    report = evaluate(trace, [rule_for(make_rule, 'P01')])
    assert report['verdict'] == expected
    if field_value is not None:
        assert all(e['step'] == 1 and e['received_position'] == 1 for e in report['evidence'])


@pytest.mark.parametrize('received', [[], ['pairing_response_pkt','pairing_response_pkt']])
def test_unique_matching_absent_or_ambiguous(make_trace, make_rule, received):
    trace = make_trace(received_lists=[received], complete=True)
    trace['steps'][0]['received_details'] = [{'packet':p,'fields':{'max_key_size':16},'source':'fuzz_result'} for p in received]
    assert evaluate(trace, [rule_for(make_rule,'P01')])['verdict'] == 'INCONCLUSIVE'


@pytest.mark.parametrize('complete,reverse,expected', [(False,False,'PASS'),(True,False,'PASS'),(False,True,'INCONCLUSIVE'),(True,True,'FAIL')])
def test_round_order_requires_correct_scope_and_history(make_trace, make_rule, complete, reverse, expected):
    events = confirm_pair()
    if reverse:
        events.reverse()
    trace = trace_with(make_trace, events, complete=complete)
    assert evaluate(trace,[rule_for(make_rule,'P05')])['verdict'] == expected


def test_no_cross_round_matching(make_trace, make_rule):
    events = confirm_pair()
    events[0]['round'] = 2
    trace = trace_with(make_trace, events)
    assert evaluate(trace,[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'


def test_missing_predecessor_complete_vs_incomplete(make_trace, make_rule):
    events = confirm_pair()[1:]
    assert evaluate(trace_with(make_trace, events),[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'
    assert evaluate(trace_with(make_trace, events, complete=True),[rule_for(make_rule,'P05')])['verdict'] == 'FAIL'
    # An absent DUT response may indicate an allowed abort; no general failure.
    assert evaluate(trace_with(make_trace, confirm_pair()[:1], complete=True),[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'


def test_duplicate_logical_occurrences_are_ambiguous(make_trace, make_rule):
    events = confirm_pair() + [event('a1-other','pairing_confirm_pkt','initiator_to_responder',1)]
    assert evaluate(trace_with(make_trace, events, complete=True),[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'


def test_context_not_inferred_from_config(make_trace, make_rule):
    trace = make_trace()
    trace['metadata']['pairing_type'] = 'sc_passkey'
    assert evaluate(trace,[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'
    trace = trace_with(make_trace, confirm_pair(), role='initiator')
    assert evaluate(trace,[rule_for(make_rule,'P05')])['rule_results'][0]['verdict'] == 'NOT_APPLICABLE'
    trace = trace_with(make_trace, confirm_pair(), method='sc_just_works')
    assert evaluate(trace,[rule_for(make_rule,'P05')])['rule_results'][0]['verdict'] == 'NOT_APPLICABLE'


def test_public_key_scope(make_trace, make_rule):
    events = [event('a','pairing_public_key_pkt','initiator_to_responder'),event('b','pairing_public_key_pkt','responder_to_initiator')]
    assert evaluate(trace_with(make_trace,events,method='sc_just_works'),[rule_for(make_rule,'P04')])['verdict'] == 'PASS'
    assert evaluate(trace_with(make_trace,list(reversed(events)),complete=True),[rule_for(make_rule,'P04')])['verdict'] == 'FAIL'


def test_responder_random_requires_both_predecessors(make_trace, make_rule):
    events = confirm_pair() + [event('ar','pairing_random_pkt','initiator_to_responder',1),event('br','pairing_random_pkt','responder_to_initiator',1)]
    assert evaluate(trace_with(make_trace,events),[rule_for(make_rule,'P06')])['verdict'] == 'PASS'
    reversed_events = [events[0],events[2],events[3],events[1]]
    assert evaluate(trace_with(make_trace,reversed_events,complete=True),[rule_for(make_rule,'P06')])['verdict'] == 'FAIL'
    assert evaluate(trace_with(make_trace,reversed_events),[rule_for(make_rule,'P06')])['verdict'] == 'INCONCLUSIVE'


@pytest.mark.parametrize('count,stage2,complete,expected', [(20,True,False,'PASS'),(19,True,False,'INCONCLUSIVE'),(19,True,True,'FAIL'),(4,False,True,'INCONCLUSIVE')])
def test_round_completion_before_progression(make_trace, make_rule, count, stage2, complete, expected):
    events = [event('round-%d'%i,'round_complete','checkpoint',i) for i in range(1,count+1)]
    if stage2:
        events.append(event('stage2','authentication_stage2','checkpoint'))
    assert evaluate(trace_with(make_trace,events,complete=complete),[rule_for(make_rule,'P07')])['verdict'] == expected


def test_twentieth_round_after_stage2_not_credited(make_trace, make_rule):
    events = [event('round-%d'%i,'round_complete','checkpoint',i) for i in range(1,20)]
    events += [event('stage2','authentication_stage2','checkpoint'),event('round-20','round_complete','checkpoint',20)]
    assert evaluate(trace_with(make_trace,events,complete=True),[rule_for(make_rule,'P07')])['verdict'] == 'FAIL'


def test_duplicate_round_and_reference_rejected(make_trace, make_rule):
    trace = trace_with(make_trace,[event('r1','round_complete','checkpoint',1)])
    trace['logical_evidence']['events'].append(event('r1-other','round_complete','checkpoint',1))
    assert validate_trace(trace)
    trace = trace_with(make_trace,confirm_pair())
    trace['logical_evidence']['events'][1]['ref'] = trace['logical_evidence']['events'][0]['ref']
    assert validate_trace(trace)
    assert evaluate(trace,[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'


def test_missing_history_reference_and_invalid_round_rejected(make_trace):
    trace = trace_with(make_trace,confirm_pair(),complete=True)
    trace['logical_evidence']['history_ref'] = None
    assert validate_trace(trace)
    trace = trace_with(make_trace,confirm_pair())
    trace['logical_evidence']['selected_round'] = True
    assert validate_trace(trace)


def test_logical_evidence_not_admitted_for_recorded_or_hardware(make_trace, make_rule):
    trace = trace_with(make_trace,confirm_pair())
    for evidence_type in ('recorded','hardware'):
        report = evaluate(trace,[rule_for(make_rule,'P05')],evidence_type)
        assert report['verdict'] == 'INCONCLUSIVE' and 'synthetic-only' in report['errors'][0]
    trace['source']['kind'] = 'semfuzz'
    assert evaluate(trace,[rule_for(make_rule,'P05')])['verdict'] == 'INCONCLUSIVE'


def test_round_order_schema_rejects_unsupported_scope():
    c = copy.deepcopy(contract('P05')['verdict_conditions']['pass'])
    c['logical_order']['scope'] = 'session'
    assert validate_condition(c)
