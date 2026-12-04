"""Round 1 source/contract checks and synthetic execution; no actual rule approval."""
import copy
import json

import pytest
from Oracle.evaluator import evaluate
from Oracle.expr import Context, evaluate_condition, UNKNOWN
from Oracle.rules import load_rules
from Oracle.schema import validate_condition, validate_trace
from RuleProposal import focused_v3
from RuleProposal.propose import known_packets, field_info
from RuleProposal.round1 import (
    CATALOGUE, FIELD_CONTRACTS, check_candidate, compile_candidate,
    read_catalogue, verify_catalogue,
)
from scripts.review_stage42_pilot import TARGETS

RECORDS = read_catalogue()['requirements']
BY_ID = {r['requirement_id']: r for r in RECORDS}


@pytest.fixture(scope='module')
def vocabulary():
    return known_packets(), field_info()


@pytest.mark.parametrize('record', RECORDS, ids=lambda c: c['requirement_id'])
def test_each_source_anchor_and_contract(record, vocabulary):
    assert check_candidate(record, *vocabulary) == []
    assert record['status'] == 'pending_review'
    assert record['pdf_reference']['printed_page'] >= record['spec']['page']
    if record['contract'] == 'blocked':
        with pytest.raises(ValueError, match='no executable contract'):
            compile_candidate(record)
    else:
        rule = compile_candidate(record)
        saved = json.loads((CATALOGUE.parent / 'proposed' / (rule['rule_id'] + '.json')).read_text())
        assert saved == rule
        assert saved['review']['history'] == []


def test_entire_catalogue_gate():
    result = verify_catalogue()
    assert result['requirements'] == 72
    assert result['source_anchors_verified'] == 72
    assert result['executable_drafts'] == 12
    assert result['blocked_requirements'] == 60
    assert result['approved'] == 0
    assert result['campaign_evaluation_ready'] is False
    assert result['llm_calls'] == 0


def test_pending_drafts_cannot_enter_production_loader():
    loaded = load_rules(str(CATALOGUE.parent / 'proposed'))
    assert not loaded.admitted
    assert len(loaded.rejected) == 12


def fixture_rule(n):
    # Only in-memory synthetic execution. Never write these fixture approvals.
    rule = compile_candidate(BY_ID['REQ-R1-%03d' % n])
    rule['status'] = 'approved'
    rule['review'] = {'history': [{'decision': 'approved', 'by': 'synthetic test fixture',
                                  'on': '2026-12-04'}]}
    return rule


FIELD_TESTS = []
for n, cases in {
    1: [(7,'PASS'),(16,'PASS'),(6,'FAIL'),(17,'FAIL')],
    11: [(0,'PASS'),(4,'PASS'),(5,'FAIL'),(255,'FAIL')],
    12: [(0,'PASS'),(1,'PASS'),(2,'FAIL'),(255,'FAIL')],
    13: [(1,'PASS'),(14,'PASS'),(0,'FAIL'),(15,'FAIL')],
    14: [(12,'PASS'),(13,'PASS'),(14,'FAIL'),(15,'FAIL')],
}.items():
    for value, verdict in cases + [(None,'INCONCLUSIVE'),(-1,'INCONCLUSIVE'),(256,'INCONCLUSIVE')]:
        FIELD_TESTS.append((n,value,verdict))


@pytest.mark.parametrize('number,value,expected', FIELD_TESTS)
def test_each_executable_field_rule(make_trace, number, value, expected):
    record = BY_ID['REQ-R1-%03d' % number]
    packet, field, _, mask = FIELD_CONTRACTS[record['contract']]
    # Exercise position-independent selection, rather than a fixed response slot.
    trace = make_trace(received_lists=[['ll_version_ind_pkt'], ['ll_feature_rsp_pkt',packet]])
    trace['steps'][1]['received_details'] = [
        {'packet':'ll_feature_rsp_pkt','fields':{},'source':'fuzz_result'},
        {'packet':packet,'fields':{} if value is None else {field:value},'source':'fuzz_result'},
    ]
    result = evaluate(trace, [fixture_rule(number)])
    assert result['verdict'] == expected
    if mask is not None and expected != 'INCONCLUSIVE':
        assert any(e.get('observed_value') == value and e.get('masked_value') == value & mask for e in result['evidence'])


@pytest.mark.parametrize('number',[1,11,12,13,14])
def test_ambiguous_field_occurrence_abstains(make_trace,number):
    packet, field, _, _ = FIELD_CONTRACTS[BY_ID['REQ-R1-%03d' % number]['contract']]
    trace = make_trace(received_lists=[[packet,packet]],complete=True)
    trace['steps'][0]['received_details'] = [{'packet':packet,'fields':{field:1},'source':'fuzz_result'} for _ in range(2)]
    assert evaluate(trace,[fixture_rule(number)])['verdict'] == 'INCONCLUSIVE'


def ref(location):
    return {'artifact_sha256':'f'*64,'location':location}


def event(name,kind,direction,round_number=None):
    return {'id':name,'kind':kind,'direction':direction,'round':round_number,'ref':ref(name)}


def logical_trace(make_trace, events, method, complete, role='responder'):
    trace=make_trace()
    trace['logical_evidence']={
        'session_id':'synthetic-round1', 'dut_role':role, 'negotiated_method':method,
        'passkey_bits':20 if method=='sc_passkey' else None, 'context_ref':ref('context'),
        'selected_round':1 if method=='sc_passkey' else None, 'events':events,
        'history_complete':complete, 'history_ref':ref('history') if complete else None,
    }
    assert validate_trace(trace)==[]
    return trace


def example(n):
    i2r,r2i='initiator_to_responder','responder_to_initiator'
    a=event('a','pairing_public_key_pkt',i2r)
    b=event('b','pairing_public_key_pkt',r2i)
    ac=event('ac','pairing_confirm_pkt',i2r,1)
    bc=event('bc','pairing_confirm_pkt',r2i,1)
    ar=event('ar','pairing_random_pkt',i2r,1)
    br=event('br','pairing_random_pkt',r2i,1)
    jc=event('jc','pairing_confirm_pkt',r2i)
    ja=event('ja','pairing_random_pkt',i2r)
    jb=event('jb','pairing_random_pkt',r2i)
    da=event('da','pairing_dhkey_check_pkt',i2r)
    db=event('db','pairing_dhkey_check_pkt',r2i)
    if n==4: return 'sc_just_works',[a,b]
    if n==5: return 'sc_passkey',[ac,bc]
    if n==6: return 'sc_passkey',[ac,bc,ar,br]
    if n==7: return 'sc_passkey',[event('round-%s'%r,'round_complete','checkpoint',r) for r in range(1,21)]+[event('stage2','authentication_stage2','checkpoint')]
    if n==24: return 'sc_just_works',[a,b,jc]
    if n==25: return 'sc_just_works',[jc,ja,jb]
    if n==31: return 'sc_passkey',[da,db]
    raise ValueError(n)


@pytest.mark.parametrize('number',[4,5,6,7,24,25,31])
@pytest.mark.parametrize('case',['pass','fail','partial','missing_target','wrong_role'])
def test_each_executable_logical_rule(make_trace,number,case):
    method,events=example(number)
    complete=True
    role='responder'
    if case=='pass': expected='PASS'
    elif case in ('fail','partial'):
        if number==7:
            events=events[:-2]+events[-1:] # nineteen complete rounds then Stage 2
        else:
            events=[events[-1]]+events[:-1]
        complete=case=='fail'
        expected='FAIL' if complete else 'INCONCLUSIVE'
    elif case=='missing_target':
        events=events[:-1]
        expected='INCONCLUSIVE'
    else:
        role='initiator'
        expected='NOT_APPLICABLE'
    trace=logical_trace(make_trace,events,method,complete,role)
    result=evaluate(trace,[fixture_rule(number)])
    assert result['rule_results'][0]['verdict']==expected


@pytest.mark.parametrize('number',[24,25,31])
def test_new_order_scopes_reject_wrong_method(make_trace,number):
    method,events=example(number)
    trace=logical_trace(make_trace,events,'legacy',True)
    assert evaluate(trace,[fixture_rule(number)])['rule_results'][0]['verdict']=='NOT_APPLICABLE'


@pytest.mark.parametrize('mask',[True,0,256,-1,'03'])
def test_invalid_octet_masks_are_rejected(mask):
    cond={'observed_received_field':{'packet':'pairing_response_pkt','field':'authentication',
          'at':'any','position':'unique_matching','op':'in','value':[0,1],'mask':mask}}
    assert validate_condition(cond)


def test_mask_cannot_turn_corrupt_value_into_valid_field(make_trace):
    cond=compile_candidate(BY_ID['REQ-R1-014'])['verdict_conditions']['pass']
    trace=make_trace()
    trace['steps'][0]['received_details']=[{'packet':'pairing_response_pkt','fields':{'authentication':257},'source':'fuzz_result'}]
    assert evaluate_condition(cond,Context(trace))[0]==UNKNOWN


@pytest.mark.parametrize('alternatives,expected',[('', 'no_rule'),('unknown alternatives', 'rejected')])
def test_original_pilot_empty_list_defect_is_normalized_only_when_empty(tmp_path,alternatives,expected):
    job=focused_v3.prepare(*TARGETS[1]) # P02 has no executable contract, no paid calls
    semantic={'quote':job['passage'],'applicability':'fixture applicability','trigger':'fixture trigger',
              'required_behavior':'fixture expected','violation':'fixture violation','missing_evidence':'fixture missing',
              'permitted_alternatives':alternatives,'required_evidence':['fixture evidence'],'structured_facts':None}
    raw=json.dumps(semantic)
    result=focused_v3.attempt(job,'test-model',lambda *_:raw,tmp_path)
    assert result['semantic_raw']==raw
    assert result['outcome']==expected
    if alternatives=='':
        assert result['semantic']['permitted_alternatives']==[]
        assert 'format_normalization' in result
    else:
        assert 'format_normalization' not in result


def test_campaign_gate_remains_closed(make_trace):
    trace=make_trace()
    trace['source']['kind']='campaign_probe'
    assert evaluate(trace,[fixture_rule(1)],evidence_type='hardware')['verdict']=='INCONCLUSIVE'


def test_jw_mislabeled_round_cannot_produce_false_failure(make_trace):
    method,events=example(25)
    events[1]['round']=1
    trace=logical_trace(make_trace,events,method,True)
    assert evaluate(trace,[fixture_rule(25)])['verdict']=='INCONCLUSIVE'
