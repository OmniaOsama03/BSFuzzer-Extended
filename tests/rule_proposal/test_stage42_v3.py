"""Mocked API regression tests for scoped extraction; no live requests."""
import json
from pathlib import Path
import sys
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.review_stage42_v3 import run
from scripts.review_stage42_pilot import TARGETS
from RuleProposal.focused_v3 import prepare, semantic_errors, FACTS, contract, FIGURE
from RuleProposal.llm import LLMError
from RuleProposal.propose import check_proposal
from test_rule_proposal import good_draft


def semantic(job):
    return {'quote':job['passage'], 'applicability':'test applicability', 'trigger':'test trigger',
            'required_behavior':'test expected behavior', 'violation':'test prohibited DUT action',
            'missing_evidence':'test missing evidence', 'permitted_alternatives':[],
            'required_evidence':['test event evidence'], 'structured_facts':FACTS.get(job['pilot_id'])}


def test_actual_sources_and_diagram_offline(tmp_path):
    out=tmp_path/'pilot'
    result=run(out,llm=lambda *_:pytest.fail('offline request'))
    assert result['targets']==10 and result['scoped_contracts']==5 and result['without_contract']==5
    assert result['calls_attempted']==0 and result['campaign_evaluation_ready'] is False
    jobs=json.loads((out/'preflight.json').read_text())
    for i in (4,5,6,7):
        annotation=jobs[i]['diagram_context']
        assert annotation['printed_page']==2321 and annotation['pdf_page_1_based']==33
        assert annotation['directed_messages_in_each_round'][0]['sender']=='A'
        assert annotation['directed_messages_in_each_round'][1]['sender']=='B'
    assert jobs[0]['evidence_available']=='observed_field_subset'
    assert all(j['evidence_available']=='not_established_in_current_campaigns' for j in jobs[1:])


def test_trigger_is_not_violation():
    job=prepare(*TARGETS[1]); draft=semantic(job)
    draft['violation']=draft['trigger']
    assert 'trigger equals DUT violation' in semantic_errors(draft,job)


def test_off_target_quote_and_wrong_structured_facts():
    job=prepare(*TARGETS[4]); draft=semantic(job)
    draft['quote']='unrelated text'; draft['structured_facts']=None
    errors=semantic_errors(draft,job)
    assert 'quote outside focused passage' in errors
    assert 'structured facts do not match reviewed scoped design' in errors


def test_placeholder_and_empty_evidence_rejected():
    job=prepare(*TARGETS[4]); draft=semantic(job)
    draft['missing_evidence']='no_rule:reason'; draft['required_evidence']=[]
    assert semantic_errors(draft,job)


def test_numeric_type_not_coerced():
    job=prepare(*TARGETS[0]); draft=semantic(job)
    draft['structured_facts']=dict(draft['structured_facts'],minimum=7.0)
    assert semantic_errors(draft,job)


def fake(messages,model):
    payload=json.loads(messages[1]['content'])
    if 'focused_passage' in payload:
        target=next(t for t in TARGETS if t[2]==payload['target'])
        return json.dumps(semantic(prepare(*target)))
    rule=good_draft()
    rule.update(spec=payload['spec'],**payload['condition_contract'])
    return json.dumps(rule)


def test_mocked_all_contracts_and_provenance(tmp_path):
    out=tmp_path/'pilot'; result=run(out,True,llm=fake)
    assert result['outcomes']=={'proposed':5,'no_rule':5}
    assert result['calls_attempted']==15 and result['approved']==0
    assert not list((out/'approved').iterdir())
    attempts=json.loads((out/'attempts.json').read_text())
    for row in attempts:
        assert 'semantic_raw' in row
        if row['outcome']=='proposed':
            rule=json.loads((out/'proposed'/(row['rule_id']+'.json')).read_text())
            assert rule['status']=='pending_review'
            assert rule['rule_id']=='RULE-SMP-%03d'%(100+int(row['pilot_id'][1:]))
            assert not check_proposal(rule,prepare(*next(t for t in TARGETS if t[0]==row['pilot_id']))['clauses'])
        else:
            assert row['gate']=='no_reviewed_executable_contract'


def test_model_cannot_override_executable_contract(tmp_path):
    def wrong(messages,model):
        payload=json.loads(messages[1]['content'])
        if 'focused_passage' in payload:
            return fake(messages,model)
        rule=good_draft(); rule.update(spec=payload['spec'],**payload['condition_contract'])
        rule['verdict_conditions']['fail']=rule['verdict_conditions']['pass']
        return json.dumps(rule)
    result=run(tmp_path/'pilot',True,llm=wrong)
    assert result['outcomes']=={'rejected':5,'no_rule':5}


def test_live_error_stops_and_is_visible(tmp_path,capsys):
    def error(*_):
        raise LLMError('fixture failure')
    result=run(tmp_path/'pilot',True,llm=error)
    assert result['attempted']==result['calls_attempted']==1
    assert result['outcomes']=={'error':1}
    assert 'fixture failure' in capsys.readouterr().out
