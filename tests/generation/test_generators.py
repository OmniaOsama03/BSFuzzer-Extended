import json
import pytest

from srcs.Generation import candidates as c
from srcs.Generation import generators as g
from scripts import stage5_generate as cli


@pytest.mark.parametrize('seed', [0, 1, 72311, 72312, 72313])
def test_template_repeatable_and_independent_branches(seed):
    a = g.template_generate(seed, 100, 100)
    b = g.template_generate(seed, 100, 100)
    assert a == b and len(a) == 200
    assert a[:100] == g.template_generate(seed, 100, 0)
    assert a[100:] == g.template_generate(seed, 0, 100)
    assert all(r['status'] == 'static_eligible' for r in a[:100])
    assert {r['payload']['field'] for r in a[:100]} == set(c.FIELDS)
    assert all(len(r['payload']['steps']) in (3, 4, 5) for r in a[100:])
    assert all(r['payload']['target'] in r['payload']['steps'] for r in a[100:])
    assert len({r['candidate_id'] for r in a}) == 200
    assert all(not r['execution_authorized'] for r in a)
    assert len(c.preview_legacy(a)['state_preview']) == c.counts(a)['state']['static_eligible']


def test_different_template_seeds_change_cases():
    a = g.template_generate(1, 20, 20)
    b = g.template_generate(2, 20, 20)
    assert [r['case_sha256'] for r in a] != [r['case_sha256'] for r in b]


@pytest.mark.parametrize('counts', [(0, 0), (-1, 1), (101, 0), (True, 1), (1.2, 1)])
def test_invalid_counts(counts):
    with pytest.raises(ValueError):
        g.template_generate(1, *counts)


@pytest.mark.parametrize('seed', [True, -1, '1'])
def test_invalid_seed(seed):
    with pytest.raises(ValueError):
        g.template_generate(seed, 1, 0)


@pytest.mark.parametrize('text,status', [(None, 'missing_text'), ('', 'invalid_json'),
    ('```json\n{"candidates": []}\n```', 'invalid_json'), ('{"candidates":', 'invalid_json'),
    ('{"candidates":[],"candidates":[]}', 'invalid_json'), ('{"candidates":[NaN]}', 'invalid_json'),
    ('{"candidates":[1e999]}', 'invalid_json'), ('[]', 'invalid_envelope'),
    ('{"candidates":{}}', 'invalid_envelope'), ('{"candidates":[],"extra":0}', 'invalid_envelope')])
def test_strict_output_parse(text, status):
    assert g.parse_response(text, 'field', 1, 1) == ([], status)


def test_overbudget_and_malformed_proposals_not_replaced():
    raw = [c.FIELD_PACKET, c.FIELD_LAYER, c.FIELDS[0], 'aB']
    text = json.dumps({'candidates': [raw, None, raw, raw]})
    rows, status = g.parse_response(text, 'field', 3, 1)
    assert status == 'parsed'
    assert [r['status'] for r in rows] == ['static_eligible', 'rejected', 'static_eligible', 'over_budget']
    assert [r['raw'] for r in rows] == [raw, None, raw, raw]
    assert c.counts(rows)['field']['duplicate_exact_eligible_occurrences'] == 1
    assert c.preview_legacy(rows)['field_preview'][c.FIELD_PACKET] == [raw, raw]


def test_missing_proposals_no_synthetic_replacement():
    assert g.parse_response('{"candidates":[]}', 'field', 5, 1) == ([], 'parsed')


@pytest.mark.parametrize('branch', ['field', 'state'])
def test_prompt_and_parameters(branch):
    params = g.request_parameters(branch, 3)
    assert params['model'] == g.MODEL and params['temperature'] == 1
    assert params['max_completion_tokens'] == 4096 and params['n'] == 1
    assert 'seed' not in params and params['response_format'] == {'type': 'json_object'}
    prompt = json.dumps(params['messages'])
    assert 'exactly 3' in prompt and 'Just Works' in prompt
    for forbidden in ('merged_augmented', 'field_semseed', 'approved rules', 'FAISS'):
        assert forbidden not in prompt


def test_cli_template_isolated_and_no_overwrite(tmp_path):
    out = tmp_path / 'run'
    args = ['--generator', 'template', '--seed', '72311', '--field-count', '4',
            '--state-count', '4', '--out', str(out)]
    assert cli.main(args) == 0
    summary = json.loads((out / 'summary.json').read_text())
    manifest = json.loads((out / 'manifest.json').read_text())
    assert manifest['partition'] == summary['partition'] == 'development'
    assert not manifest['hardware_run'] and not manifest['final_evaluation']
    assert summary['branch_counts']['state']['static_eligible'] == 3
    assert summary['branch_counts']['state']['status_counts']['ineligible'] == 1
    before = (out / 'summary.json').read_bytes()
    assert cli.main(args) == 2 and (out / 'summary.json').read_bytes() == before
    assert all(c.file_hash(out / name) == sha for name, sha in summary['artifact_sha256'].items())


@pytest.mark.parametrize('extra', [[], ['--live'], ['--live', '--max-api-requests', '1'],
                                   ['--live', '--max-api-requests', '3']])
def test_direct_cli_needs_explicit_budget(tmp_path, extra):
    out = tmp_path / 'run'
    args = ['--generator', 'direct_llm', '--seed', '1', '--field-count', '1',
            '--state-count', '1', '--out', str(out)] + extra
    assert cli.main(args) == 2 and not out.exists()


def test_output_inside_repository_rejected():
    with pytest.raises(ValueError, match='outside repository'):
        cli.create_output(cli.ROOT / 'do_not_create')
