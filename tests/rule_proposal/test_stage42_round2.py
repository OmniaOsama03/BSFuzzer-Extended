"""Regression tests for every new draft, with synthetic scoped observations only."""
import copy
import json
import pytest
from Oracle.evaluator import evaluate, _rule_result
from Oracle.expr import Context
from Oracle.rules import load_rules
from Oracle.schema import validate_trace, validate_rule
from RuleProposal.round2 import CONTRACTS, OUT, audit, build_rule, catalogue, make_trace

CANDIDATES={int(c['requirement_id'].split('-')[-1]):c for c in catalogue()}

@pytest.mark.parametrize('n',sorted(CONTRACTS))
@pytest.mark.parametrize('case',['pass','fail','missing','not_applicable','missing_scope'])
def test_each_new_contract(n,case):
    scope,pre,test,base,good,bad,note=CONTRACTS[n]
    # These fixtures represent fully observed synthetic occurrences. The new
    # absence gate needs this explicitly; separate Stage 4.6 tests remove it.
    vals={'scope':scope,'scope_complete':True,**base,**(bad if case=='fail' else good)}
    if case=='missing':
        for key in good: vals.pop(key,None)
    if case=='not_applicable': vals['scope']='wire_pdu' if scope!='wire_pdu' else 'timer'
    if case=='missing_scope': vals.pop('scope')
    trace=make_trace(vals)
    rule=build_rule(CANDIDATES[n])
    assert not validate_trace(trace)
    assert not validate_rule(rule)
    result=_rule_result(rule,Context(trace))
    assert not result['errors']
    assert result['verdict']=={'pass':'PASS','fail':'FAIL','missing':'INCONCLUSIVE','not_applicable':'NOT_APPLICABLE','missing_scope':'INCONCLUSIVE'}[case]


def test_audit_and_pending_gate():
    report=audit()
    assert report['candidate_requirements']==87
    assert report['executable_drafts']==76
    assert report['blocked']==11
    loaded=load_rules(str(OUT/'proposed'))
    assert not loaded.admitted and len(loaded.rejected)==76

@pytest.mark.parametrize('value',[True,-1,256,'0x08'])
def test_bad_octet_rejected(value):
    trace=make_trace({'scope':'feature_exchange','response_auth':value})
    assert validate_trace(trace)


def test_fabricated_reference_and_unknown_fact_rejected():
    trace=make_trace({'scope':'feature_exchange'})
    trace['scoped_facts']['facts']['scope']['ref']['artifact_sha256']='fake'
    assert validate_trace(trace)
    assert validate_trace(make_trace({'verdict':'PASS'}))


def test_no_real_scoped_fact_bypass():
    trace=make_trace({'scope':'feature_exchange','role':'responder','dut_sc':True,'peer_sc':True,'method':'sc_passkey'})
    trace['source']['kind']='recorded'
    assert evaluate(trace,[],evidence_type='recorded')['verdict']=='INCONCLUSIVE'
    assert 'synthetic-only' in str(evaluate(trace,[],evidence_type='recorded')['errors'])
    assert _rule_result(build_rule(CANDIDATES[3]),Context(trace))['verdict']=='INCONCLUSIVE'


def test_multiple_rules_select_by_context():
    trace=make_trace({'scope':'feature_exchange','role':'responder','dut_sc':True,'peer_sc':True,'method':'sc_passkey','response_seen':True,'dut_mitm':True,'response_auth':8})
    results={n:_rule_result(build_rule(CANDIDATES[n]),Context(trace))['verdict'] for n in (3,15,16,74,76)}
    assert results=={3:'PASS',15:'FAIL',16:'PASS',74:'NOT_APPLICABLE',76:'NOT_APPLICABLE'}


def test_rejection_alternatives_and_missing_opcode():
    scope,pre,test,base,good,bad,note=CONTRACTS[10]
    rule=build_rule(CANDIDATES[10])
    for extra,want in [({'ll_action':'reject','error_code':6},'PASS'),({'ll_action':'reject_ext','error_code':6},'INCONCLUSIVE'),({'ll_action':'reject_ext','error_code':6,'reject_opcode':3},'PASS')]:
        assert _rule_result(rule,Context(make_trace({'scope':scope,**base,**extra})))['verdict']==want


def test_key_mask_checks_original_low_bits():
    rule=build_rule(CANDIDATES[19]); vals={'scope':'key_use','negotiated_size':7,'generated_key':2**120+42}
    for value,want in [(42,'PASS'),(43,'FAIL'),(2**56+42,'FAIL')]:
        assert _rule_result(rule,Context(make_trace({**vals,'used_key':value})))['verdict']==want

@pytest.mark.parametrize('number,opcode,length',[(76,2,7),(77,3,17),(78,4,17),(79,5,2),(80,12,65),(81,13,17),(82,14,2),(83,8,17),(84,9,8),(85,10,17)])
@pytest.mark.parametrize('case',['valid','too_long','too_short','partial','tester_tx'])
def test_wire_bytes_to_verdict(number,opcode,length,case):
    from Oracle.adapters.smp_wire import synthetic_wire_facts
    actual=length+(1 if case=='too_long' else -1 if case=='too_short' else 0)
    trace=make_trace({})
    trace['scoped_facts']=synthetic_wire_facts(bytes([opcode])+bytes(actual-1),complete=case!='partial',dut_tx=case!='tester_tx',occurrence_id='wire-example',ref={'artifact_sha256':'a'*64,'location':'synthetic bytes'})
    rule=build_rule(CANDIDATES[number])
    assert _rule_result(rule,Context(trace))['verdict']=={'valid':'PASS','too_long':'FAIL','too_short':'FAIL','partial':'INCONCLUSIVE','tester_tx':'NOT_APPLICABLE'}[case]
