import json
from pathlib import Path
import sys

import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.review_stage42_focused import run, TARGETS
from RuleProposal.focused import prepare, semantic_errors, logical_errors, event_conditions
from RuleProposal.llm import LLMError
from test_rule_proposal import good_draft


def semantic(job):
    return dict(quote=job['passage'], applicability='test fixture', required_behavior='test fixture', violation='test fixture', missing_evidence='test fixture')


def test_actual_anchors_and_offline(tmp_path):
    out = tmp_path / 'pilot'
    result = run(out, llm=lambda *_: pytest.fail('offline API call'))
    assert result['targets'] == 10 and result['calls_attempted'] == 0
    assert result['capability_blocked_targets'] == 9
    jobs = json.loads((out / 'preflight.json').read_text())
    assert 'otherwise LE Legacy pairing shall be used.' in jobs[2]['passage']
    assert 'after a Pause Encryption Procedure' in jobs[9]['passage']
    assert not list((out / 'approved').iterdir())


def test_off_target_quote():
    job = prepare(*TARGETS[0])
    record = semantic(job)
    record['quote'] = 'unrelated requirement'
    assert semantic_errors(record, job['passage']) == ['quote outside focused passage']


def test_direct_unreachable_failure():
    rule = good_draft()
    event = rule['verdict_conditions']['pass']
    rule['required_events'] = [event]
    rule['verdict_conditions']['fail'] = {'not': event}
    assert any('unreachable fail' in e for e in logical_errors(rule))


def test_successful_mock_pipeline(tmp_path):
    out = tmp_path / 'pilot'
    def fake(messages, model):
        payload = json.loads(messages[1]['content'])
        if 'focused_passage' in payload:
            return json.dumps(semantic({'passage': payload['focused_passage']}))
        rule = good_draft()
        rule.update(spec=payload['spec'], preconditions=[], required_events=[], observation_requirements=[], verdict_conditions=event_conditions())
        return json.dumps(rule)
    result = run(out, True, llm=fake)
    assert result['outcomes'] == {'proposed': 1, 'no_rule': 9}
    assert result['calls_attempted'] == 11
    assert not list((out / 'approved').iterdir())
    records = json.loads((out / 'attempts.json').read_text())
    assert records[0]['compile_raw'] and records[1]['gate'] == 'current_evidence_capability'


def test_model_cannot_override_capability_gate(tmp_path):
    def fake(messages, model):
        payload = json.loads(messages[1]['content'])
        return json.dumps(semantic({'passage': payload['focused_passage']})) if 'focused_passage' in payload else json.dumps(good_draft())
    result = run(tmp_path / 'pilot', True, llm=fake)
    assert result['outcomes'] == {'rejected': 1, 'no_rule': 9}


def test_api_failure_stops(tmp_path):
    def fail(*_):
        raise LLMError('fixture')
    result = run(tmp_path / 'pilot', True, llm=fail)
    assert result['attempted'] == result['calls_attempted'] == 1
    assert result['outcomes'] == {'error': 1}
