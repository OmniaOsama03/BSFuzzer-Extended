"""Installed SDK and actual vendored packet encoding checks, never live I/O."""
from contextlib import ExitStack
import json
import socket
import subprocess
import sys
from unittest.mock import patch

import pytest

from srcs.Generation import candidates as c
from srcs.Generation import generators as g
from scripts import stage5_generate as cli
from srcs.Comparison.pilot_usage import http_backends, endpoint


@pytest.mark.parametrize('scenario', ['success', 'malformed', 'truncated', 'missing_usage', 'http_error'])
def test_default_openai_sdk_mock_http(tmp_path, scenario):
    OpenAI = pytest.importorskip('openai').OpenAI
    observed = []
    def fake_for(module):
        def fake(transport, request):
            assert endpoint(request) == 'generation'
            payload = json.loads(request.content)
            observed.append(payload)
            branch = 'field' if len(observed) == 1 else 'state'
            assert all(payload[key] == value for key, value in g.request_parameters(branch, 1).items())
            assert not any(key in payload for key in ('tools', 'seed', 'functions'))
            if scenario == 'http_error' and branch == 'field':
                return module.Response(429, request=request, json={'error': {'message': 'fixture'}})
            raw = ([c.FIELD_PACKET, c.FIELD_LAYER, c.FIELDS[0], 'aB'] if branch == 'field'
                   else {'packet_name': c.BASE_PATH[-1], 'path': ','.join(c.BASE_PATH)})
            content = json.dumps({'candidates': [raw]})
            if scenario == 'malformed' and branch == 'field': content = 'broken JSON'
            finish = 'length' if scenario == 'truncated' and branch == 'field' else 'stop'
            body = {'id': 'fixture', 'object': 'chat.completion', 'created': 1,
                    'model': g.MODEL, 'choices': [{'index': 0, 'finish_reason': finish,
                    'message': {'role': 'assistant', 'content': content}}],
                    'usage': {'prompt_tokens': 7, 'completion_tokens': 2, 'total_tokens': 9}}
            if scenario == 'missing_usage' and branch == 'field': body.pop('usage')
            return module.Response(200, request=request, json=body)
        return fake
    def forbidden(*args, **kwargs):
        raise AssertionError('network forbidden in offline SDK check')
    with ExitStack() as stack:
        stack.enter_context(patch.object(socket.socket, 'connect', forbidden))
        stack.enter_context(patch.object(socket.socket, 'connect_ex', forbidden))
        stack.enter_context(patch.object(socket, 'getaddrinfo', forbidden))
        seen = set()
        for module in http_backends():
            if module.HTTPTransport not in seen:
                stack.enter_context(patch.object(module.HTTPTransport, 'handle_request', fake_for(module)))
                seen.add(module.HTTPTransport)
        rows, receipts, usage, complete = cli.direct_generate(tmp_path, 7, 1, 1, 2,
            client_factory=lambda: OpenAI(api_key='offline-fixture', base_url='https://api.openai.com/v1',
                                          max_retries=0, timeout=g.TIMEOUT_SECONDS))
    expected_requests = 1 if scenario in ('missing_usage', 'http_error') else 2
    assert len(observed) == usage['observed_requests'] == expected_requests
    assert usage['sdk_clients_attached'] >= 1 and usage['blocked_requests'] == 0
    assert complete == (scenario == 'success')
    assert (tmp_path / 'requests.json').exists()
    assert (tmp_path / 'state_response.json').exists() == (expected_requests == 2)
    assert usage['usage_verified'] == (scenario not in ('missing_usage', 'http_error'))
    if scenario == 'success':
        assert len(rows) == 2 and all(r['status'] == 'static_eligible' for r in rows)
        assert usage['reported_total_tokens'] == 18 and usage['priced_requests'] == 2
        assert usage['observed_token_cost_usd'] == pytest.approx((14 * .4 + 4 * 1.6) / 1e6)
    elif scenario in ('malformed', 'truncated'):
        assert len(rows) == 1 and receipts[0]['status'] != 'parsed'
    elif scenario == 'http_error':
        assert not rows and receipts[0]['status'] == 'request_failed'
    else:
        assert len(rows) == 1 and not receipts[0]['usage_reconciled']


def test_request_budget_checked_before_client(tmp_path):
    def forbidden():
        pytest.fail('client should not be constructed')
    with pytest.raises(ValueError, match='allowance'):
        cli.direct_generate(tmp_path, 1, 1, 1, 1, forbidden)
    assert not list(tmp_path.iterdir())


def test_vendored_scapy_field_serialization():
    # The inherited runner adds libs/ to sys.path. Check that exact vendored
    # implementation in a separate interpreter, not a random system Scapy.
    code = '''
import importlib.util, sys
if importlib.util.find_spec('crcmod') is None:
    sys.exit(77)
from scapy.layers.bluetooth import SM_Pairing_Request
from srcs.Generation.candidates import FIELDS
from srcs.Test_Seq_Generation.mutation_execution import validate_field_mutation
assert '/libs/scapy/' in sys.modules['scapy'].__file__.replace('\\\\', '/')
for offset, field in enumerate(FIELDS):
    for value in range(256):
        packet = SM_Pairing_Request()
        before = bytes(packet)
        raw = ['pairing_request_pkt', 'SM_Pairing_Request', field, f'{value:02x}']
        pre = validate_field_mutation(raw, 8)
        assert pre.ready
        packet.setfieldval(field, pre.value_bytes)
        after = bytes(packet)
        assert len(after) == 6
        assert after == before[:offset] + bytes([value]) + before[offset+1:]
'''
    result = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, "libs");\n' + code],
                            cwd=cli.ROOT, capture_output=True, text=True, timeout=60)
    if result.returncode == 77:
        pytest.skip('crcmod required for vendored Scapy')
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('scenario', ['success', 'invalid_json', 'usage_mismatch', 'missing_usage',
                                      'unobserved', 'interrupted', 'exception'])
def test_orchestration_with_synthetic_transport(tmp_path, monkeypatch, scenario):
    """Exercise orchestration locally even without OpenAI; NOT an SDK test."""
    from contextlib import contextmanager
    from types import SimpleNamespace
    audits = []
    calls = []
    class FakeAudit:
        def __init__(self, limit):
            self.events = []; self.blocked = 0; self.sdk_clients_attached = 0
            assert limit == 2
            audits.append(self)
        def attach(self, client): self.sdk_clients_attached += 1
        @contextmanager
        def observe(self): yield self
        def finalize(self): pass
    class FakeResponse:
        model = g.MODEL
        _request_id = 'synthetic-request'
        def __init__(self, raw, missing=False):
            content = json.dumps({'candidates': [raw]})
            if scenario == 'invalid_json' and len(calls) == 1: content = 'invalid'
            self.choices = [SimpleNamespace(finish_reason='stop', message=SimpleNamespace(content=content))]
            self.usage = None if missing else SimpleNamespace(prompt_tokens=7, completion_tokens=2, total_tokens=9)
        def model_dump(self, mode):
            return {'model': self.model, 'choices': [{'message': {'content': self.choices[0].message.content}}]}
    class FakeClient:
        _client = object()
        def __enter__(self):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))
            return self
        def __exit__(self, *args): pass
        def create(self, **parameters):
            calls.append(parameters)
            first = len(calls) == 1
            if first and scenario == 'interrupted': raise KeyboardInterrupt
            if first and scenario == 'exception': raise RuntimeError('secret fixture')
            if not (first and scenario == 'unobserved'):
                audits[0].events.append({'kind': 'generation', 'model': g.MODEL,
                    'usage_status': 'reported', 'input_tokens': 8 if first and scenario == 'usage_mismatch' else 7,
                    'output_tokens': 2, 'total_tokens': 10 if first and scenario == 'usage_mismatch' else 9})
            raw = ([c.FIELD_PACKET, c.FIELD_LAYER, c.FIELDS[0], 'aB'] if first else
                   {'packet_name': c.BASE_PATH[-1], 'path': ','.join(c.BASE_PATH)})
            return FakeResponse(raw, missing=first and scenario == 'missing_usage')
    monkeypatch.setattr(cli, 'TransportAudit', FakeAudit)
    rows, receipts, usage, complete = cli.direct_generate(tmp_path, 1, 1, 1, 2, FakeClient)
    assert complete == (scenario == 'success')
    assert len(calls) == (2 if scenario in ('success', 'invalid_json') else 1)
    assert usage['usage_verified'] == (scenario in ('success', 'invalid_json'))
    assert len(receipts) == len(calls)
    assert 'secret fixture' not in (tmp_path / 'field_receipt.json').read_text()
    if scenario == 'success': assert len(rows) == 2
    if scenario == 'invalid_json': assert len(rows) == 1 and receipts[0]['status'] == 'invalid_json'
    if scenario == 'interrupted': assert receipts[0]['status'] == 'interrupted'
    if scenario == 'exception': assert receipts[0]['error_type'] == 'RuntimeError'


def test_client_startup_failure_is_accounted_without_secret(tmp_path):
    def fail():
        raise RuntimeError('private startup fixture')
    rows, receipts, usage, complete = cli.direct_generate(tmp_path, 1, 1, 1, 2, fail)
    assert not rows and not receipts and not complete
    assert usage['observed_requests'] == 0 and not usage['usage_verified']
    error = json.loads((tmp_path / 'client_error.json').read_text())
    assert error == {'error_type': 'RuntimeError'}
