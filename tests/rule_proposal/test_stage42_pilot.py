import json
from pathlib import Path
import sys

import pytest
from RuleProposal import propose as P
from RuleProposal.llm import LLMError
from test_rule_proposal import good_draft, REF

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import review_stage42_pilot as pilot


def test_real_clause_preflight(tmp_path):
    def forbidden(*args):
        pytest.fail('dry run must not call LLM')
    out = tmp_path / 'pilot'
    result = pilot.run(out, llm=forbidden)
    assert result['targets'] == 10 and result['attempted'] == 0
    records = json.loads((out / 'preflight.json').read_text())
    assert len(records) == 10
    assert all(r['clause_text_sha256'] and 'REVIEW TARGET' in r['messages'][1]['content'] for r in records)
    assert not list((out / 'approved').iterdir())


def test_no_rule_pilot(tmp_path):
    out = tmp_path / 'pilot'
    result = pilot.run(out, generate=True, llm=lambda *_: '{"no_rule":"unsupported evidence"}')
    assert result['outcomes'] == {'no_rule': 10}
    assert result['approved'] == 0 and not result['semantic_accuracy_verified']
    assert len(json.loads((out / 'attempts.json').read_text())) == 10


def test_api_error_stops_pilot(tmp_path):
    def fail(*_):
        raise LLMError('test failure')
    result = pilot.run(tmp_path / 'pilot', generate=True, llm=fail)
    assert result['attempted'] == 1 and result['outcomes'] == {'error': 1}


def test_refuse_overwrite(tmp_path):
    with pytest.raises(FileExistsError):
        pilot.run(tmp_path)


@pytest.mark.parametrize('kind', ['received_field', 'observed_received_field'])
def test_received_field_vocabulary(kind):
    rule = good_draft()
    body = {'packet': 'pairing_failed_pkt', 'field': 'invented', 'op': '==', 'value': 6, 'at': 0}
    if kind == 'observed_received_field':
        body['position'] = 0
    rule['verdict_conditions']['pass'] = {kind: body}
    clause = P.find_clause('Vol 3, Part H', '2.3.4')
    assert any('unsupported received field' in e for e in P.check_proposal(rule, [clause]))
    body['field'] = 'reason'
    assert not P.check_proposal(rule, [clause])


def test_identical_pass_fail():
    rule = good_draft()
    rule['verdict_conditions']['fail'] = rule['verdict_conditions']['pass']
    assert 'identical pass and fail conditions' in P.check_proposal(rule, [P.find_clause('Vol 3, Part H', '2.3.4')])


def test_signature_ignores_identity():
    a, b = good_draft(), good_draft()
    b['rule_id'] = 'RULE-X-123'
    assert pilot.signature(a) == pilot.signature(b)
    b['verdict_conditions']['pass'] = b['verdict_conditions']['fail']
    assert pilot.signature(a) != pilot.signature(b)


def test_malformed_reply_logged(tmp_path):
    for sub in ('proposed', 'approved'):
        (tmp_path / sub).mkdir()
    rule = good_draft()
    rule['preconditions'] = None
    result = P.propose(REF, llm=lambda *_: json.dumps(rule), rules_dir=str(tmp_path))
    assert result['outcome'] == 'rejected' and result['messages'] and result['clause_text_sha256']
    assert not list((tmp_path / 'proposed').iterdir())
