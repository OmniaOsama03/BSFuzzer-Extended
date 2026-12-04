"""New scoped contracts; no tests claim hardware evidence or ground truth."""
import json
from pathlib import Path

import pytest
from Oracle.evaluator import _rule_result
from Oracle.expr import Context
from Oracle.rules import load_rules
from Oracle.schema import validate_rule, validate_trace
from Oracle.adapters.campaign_validation import _contract_map, contract_digest
from RuleProposal.round3 import CONTRACTS, OUT, audit, build_rule, catalogue, make_trace, ORDER

CANDIDATES = {int(c['requirement_id'].split('-')[-1]): c for c in catalogue()}


def verdict(n, changes=None, remove=(), source='synthetic'):
    scope, _, _, base, good, _, _ = CONTRACTS[n]
    values = {'scope':scope,'scope_complete':True,**base,**good,**(changes or {})}
    for key in remove:
        values.pop(key,None)
    trace = make_trace(values)
    trace['source']['kind'] = source
    assert not validate_trace(trace)
    rule = build_rule(CANDIDATES[n])
    assert not validate_rule(rule)
    result = _rule_result(rule,Context(trace))
    assert not result['errors']
    return result['verdict']


@pytest.mark.parametrize('n',sorted(CONTRACTS))
@pytest.mark.parametrize('case',['pass','fail','missing','not_applicable','missing_scope','incomplete','unknown_completeness'])
def test_new_rule_cases(n,case):
    scope,_,_,_,good,bad,_ = CONTRACTS[n]
    changes,remove = {},[]
    if case=='fail': changes=bad
    elif case=='missing': remove=list(good)
    elif case=='not_applicable': changes={'scope':'wire_pdu'}
    elif case=='missing_scope': remove=['scope']
    elif case=='incomplete': changes={'scope_complete':False}
    elif case=='unknown_completeness': remove=['scope_complete']
    assert verdict(n,changes,remove)=={'pass':'PASS','fail':'FAIL','missing':'INCONCLUSIVE',
        'not_applicable':'NOT_APPLICABLE','missing_scope':'INCONCLUSIVE','incomplete':'INCONCLUSIVE',
        'unknown_completeness':'INCONCLUSIVE'}[case]


# Independent explicit expected table from the PDF, not generated from IO_MATRIX.
@pytest.mark.parametrize('responder,initiator,expected',[
    (r,i,m) for r,row in enumerate([
        ['sc_just_works','sc_just_works','sc_passkey','sc_just_works','sc_passkey'],
        ['sc_just_works','sc_numeric_comparison','sc_passkey','sc_just_works','sc_numeric_comparison'],
        ['sc_passkey','sc_passkey','sc_passkey','sc_just_works','sc_passkey'],
        ['sc_just_works']*5,
        ['sc_passkey','sc_numeric_comparison','sc_passkey','sc_just_works','sc_numeric_comparison']]) for i,m in enumerate(row)])
def test_all_io_pairs(responder,initiator,expected):
    base={'response_iocap':responder,'request_iocap':initiator}
    assert verdict(90,{**base,'method':expected})=='PASS'
    for method in ('sc_just_works','sc_passkey','sc_numeric_comparison','sc_oob','legacy'):
        if method!=expected:
            assert verdict(90,{**base,'method':method})=='FAIL'
    assert verdict(90,base,remove=['method'])=='INCONCLUSIVE'


@pytest.mark.parametrize('first',range(6))
@pytest.mark.parametrize('second',range(6))
def test_sc_distribution_order(first,second):
    assert verdict(53,{'distribution_first':ORDER[first],'distribution_second':ORDER[second]})==('PASS' if first<second else 'FAIL')


@pytest.mark.parametrize('code,expected',[(0,'PASS'),(1,'NOT_APPLICABLE'),(14,'NOT_APPLICABLE'),(15,'PASS'),(255,'PASS')])
def test_reserved_code_boundaries(code,expected):
    assert verdict(34,{'received_opcode':code})==expected
    assert verdict(34,{'received_opcode':code,'pairing_supported':False})=='NOT_APPLICABLE'


@pytest.mark.parametrize('factor,old,cap,new,expected',[(2,100,500,200,'PASS'),(3,100,500,300,'PASS'),
    (3,100,250,250,'PASS'),(3,250,250,250,'PASS'),(2,100,500,199,'FAIL'),
    (3,100,500,500,'FAIL'),(1,100,500,100,'NOT_APPLICABLE')])
def test_backoff_policy(factor,old,cap,new,expected):
    assert verdict(43,{'growth_factor':factor,'previous_wait_ms':old,'wait_cap_ms':cap,'next_wait_ms':new})==expected


@pytest.mark.parametrize('n',[26,28])
def test_nonce_provenance_not_value(n):
    assert verdict(n,{'nonce_generated':False},remove=['nonce_generation_id'])=='FAIL'
    assert verdict(n,remove=['nonce_generation_id'])=='INCONCLUSIVE'
    assert verdict(n,{'nonce_generation_id':5,'selected_nonce_generation_id':5})=='PASS'
    assert verdict(n,{'nonce_generation_id':5,'selected_nonce_generation_id':4})=='FAIL'


@pytest.mark.parametrize('flags,observed,result,expected',[(4,4,True,'PASS'),(0,0,False,'PASS'),(12,4,True,'PASS'),
    (4,0,True,'FAIL'),(4,4,False,'FAIL'),(0,0,True,'FAIL')])
def test_mitm_subcheck(flags,observed,result,expected):
    assert verdict(46,{'request_auth':flags,'security_checked_auth':observed,'security_check_result':result})==expected


def test_no_security_check_and_wrong_key():
    assert verdict(46,{'security_check_count':0},remove=['security_checked_auth','security_check_result'])=='FAIL'
    assert verdict(47,{'security_checked_key_id':11})=='FAIL'
    assert verdict(47,{'mitm_only_check':False})=='NOT_APPLICABLE'
    assert verdict(47,remove=['existing_key_mitm'])=='INCONCLUSIVE'


@pytest.mark.parametrize('action,code',list(zip(('started','digit_entered','digit_erased','cleared','completed'),range(5))))
def test_keypress_actions(action,code):
    assert verdict(92,{'keypress_action':action,'wire_notification_type':code})=='PASS'
    assert verdict(92,{'keypress_action':action,'wire_notification_type':(code+1)%5})=='FAIL'
    assert verdict(92,{'keypress_action':action,'keypress_notification_count':0},remove=['wire_notification_type'])=='FAIL'
    assert verdict(92,{'request_auth':0})=='NOT_APPLICABLE'


@pytest.mark.parametrize('n',sorted(CONTRACTS))
def test_no_real_fact_injection(n):
    # Even validly shaped data in a caller-supplied recorded trace is not trusted.
    assert verdict(n,source='recorded')=='INCONCLUSIVE'


def test_audit_and_approval_gate():
    result=audit()
    assert result['executable_drafts']==102
    assert result['formerly_blocked_scoped_drafts']==11
    assert result['additional_requirements']==15
    assert result['campaign_evidence_contracts']==19
    assert result['human_approved']==0
    loaded=load_rules(str(OUT/'proposed'))
    assert not loaded.admitted and len(loaded.rejected)==102
    contracts=_contract_map()
    for rid,contract in contracts.items():
        rule=json.loads((OUT/'proposed'/(rid+'.json')).read_text())
        assert contract_digest(rule)==contract['rule_sha256']


@pytest.mark.parametrize('key,value',[('scope_complete',1),('growth_factor',True),('received_opcode',256),
    ('configured_min',-1),('expected_mackey',2**128),('distribution_first','other'),('selected_nonce_generation_id',-1)])
def test_invalid_new_observation(key,value):
    assert validate_trace(make_trace({key:value}))
