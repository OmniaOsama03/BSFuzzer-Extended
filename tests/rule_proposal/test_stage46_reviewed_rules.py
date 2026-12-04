"""Execute the actual revised drafts, not the historical rule builders.

All observations here are synthetic. No human approval or hardware certification.
"""
import json
from pathlib import Path
import pytest
from Oracle.evaluator import _rule_result
from Oracle.expr import Context
from Oracle.rules import load_rules
from Oracle.schema import validate_rule, validate_trace
from Oracle.scoped_facts import ABSENCE_VALUES
from RuleProposal.round2 import CONTRACTS as ROUND2, make_trace as facts_trace
from RuleProposal.round3 import CONTRACTS as ROUND3
from test_stage42_round1 import (BY_ID, FIELD_CONTRACTS, example, logical_trace)

ROOT = Path(__file__).resolve().parents[2]
DRAFTS = ROOT / 'rules/reviewed/proposed'
RULES = {int(p.stem[-3:]): json.loads(p.read_text()) for p in DRAFTS.glob('*.json')}
SCOPED = {**ROUND2, **ROUND3}


def result(n, trace):
    assert not validate_trace(trace)
    assert not validate_rule(RULES[n])
    out = _rule_result(RULES[n], Context(trace))
    assert not out['errors']
    return out['verdict']


def fixture_values(n, good=True):
    scope, _, _, base, compliant, noncompliant, _ = SCOPED[n]
    vals = {'scope': scope, 'scope_complete': True, **base, **(compliant if good else noncompliant)}
    if n in (9, 22, 41, 42, 74, 89):
        vals['pairing_continued'] = True
    if n in (50, 51, 55):
        vals['dut_tx'] = True
    if n == 53:
        vals['role'] = 'responder'
        vals['distribution_first'] = 'initiator_identity_information' if not good else 'responder_identity_information'
        vals['distribution_second'] = 'responder_identity_address_information'
    if n == 20:
        vals['special_cases_excluded'] = vals.pop('excluded_special_case')
    if n == 22:
        vals.update(request_auth=8, response_auth=8, request_oob=0, response_oob=0)
    if n == 89:
        vals.update(request_auth=8, response_auth=8, request_oob=1, response_oob=0)
    if n == 34:
        vals['reserved_response_count'] = 0 if good else 1
    if n in (35, 36, 37):
        vals['timer_reset'] = good
    if n in (63, 64):
        vals.update(request_auth=8 if good else 0, response_auth=8)
    if n == 52:
        vals.update(role='responder', dut_signing_information_sent=good)
    if n == 88:
        vals['dut_min'] = vals.pop('configured_min')
    return vals


@pytest.mark.parametrize('n', sorted(set(RULES) & set(SCOPED)))
@pytest.mark.parametrize('good', [True, False])
def test_revised_scoped_rule_positive_and_negative(n, good):
    assert result(n, facts_trace(fixture_values(n, good))) == ('PASS' if good else 'FAIL')


@pytest.mark.parametrize('n', sorted(set(RULES) & set(SCOPED)))
def test_missing_scope_is_inconclusive(n):
    values = fixture_values(n)
    values.pop('scope')
    assert result(n, facts_trace(values)) == 'INCONCLUSIVE'


@pytest.mark.parametrize('n', [1, 11, 12, 13, 14])
@pytest.mark.parametrize('good', [True, False])
def test_revised_field_rules(make_trace, n, good):
    packet, field, _, _ = FIELD_CONTRACTS[BY_ID['REQ-R1-%03d' % n]['contract']]
    examples = {1:(16,6), 11:(4,5), 12:(1,2), 13:(6,0), 14:(1,2)}
    trace = make_trace(received_lists=[[packet]])
    trace['steps'][0]['received_details'] = [{'packet':packet,'fields':{field:examples[n][not good]},'source':'fuzz_result'}]
    assert result(n,trace) == ('PASS' if good else 'FAIL')


@pytest.mark.parametrize('n', [4, 5, 6, 7, 24, 25, 31])
@pytest.mark.parametrize('good', [True, False])
def test_revised_logical_rules(make_trace,n,good):
    method,events = example(n)
    if not good:
        events = events[:-2]+events[-1:] if n==7 else [events[-1]]+events[:-1]
    assert result(n,logical_trace(make_trace,events,method,True)) == ('PASS' if good else 'FAIL')


@pytest.mark.parametrize('n', [33, 34, 39, 40, 50, 52, 57, 70, 97, 99])
def test_absence_not_credited_without_complete_occurrence(n):
    values=fixture_values(n)
    # Cases in which the decisive fact is absence rather than presence.
    if n in (39,52,57,70,97): values=fixture_values(n,False)
    values.pop('scope_complete')
    assert result(n,facts_trace(values)) == 'INCONCLUSIVE'


@pytest.mark.parametrize('n', [9, 41, 42])
def test_tester_rejection_not_dut_fault(n):
    values=fixture_values(n,False)
    values['pairing_continued']=False
    assert result(n,facts_trace(values)) == 'NOT_APPLICABLE'


@pytest.mark.parametrize('n', [50,51,55])
def test_tester_transmission_not_dut_fault(n):
    values=fixture_values(n,False)
    values['dut_tx']=False
    assert result(n,facts_trace(values)) == 'NOT_APPLICABLE'


def test_observed_invalid_size_is_not_invalid_trace():
    values=fixture_values(18)
    values['negotiated_size']=6
    assert result(18,facts_trace(values))=='FAIL'
    values['negotiated_size']=255
    assert result(18,facts_trace(values))=='FAIL'
    values['request_max']=6
    assert result(18,facts_trace(values))=='NOT_APPLICABLE'


def test_legacy_method_cannot_evade_just_works_rule():
    values=fixture_values(22)
    values['method']='legacy'
    assert result(22,facts_trace(values))=='FAIL'
    values['request_auth']=12
    assert result(22,facts_trace(values))=='NOT_APPLICABLE'


def test_timer_latency_not_a_violation():
    for n in (35,36,37):
        values=fixture_values(n)
        values['timer_after_ms']=1
        assert result(n,facts_trace(values))=='PASS'


def test_reserved_dispatch_can_be_compliant():
    values=fixture_values(34)
    values['reserved_dispatch_count']=1
    assert result(34,facts_trace(values))=='PASS'


def test_reviewed_collection_and_approval_boundary():
    assert set(RULES)==set(range(1,103))-{8,27}
    assert all(not validate_rule(rule) for rule in RULES.values())
    assert len(set(RULES) & set(SCOPED))==88  # five field and seven logical drafts
    loaded=load_rules(DRAFTS)
    assert not loaded.admitted and len(loaded.rejected)==100
    assert all(r['review']['history']==[] and r['status']=='pending_review' for r in RULES.values())


def test_contradictory_legacy_aliases_rejected():
    assert validate_trace(facts_trace({'scope':'feature_exchange','dut_min':7,'configured_min':16}))
    assert validate_trace(facts_trace({'scope':'invalid_command','excluded_special_case':True,'special_cases_excluded':False}))
