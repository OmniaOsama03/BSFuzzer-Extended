"""Stage 5.6 platform wiring: policy fixed by code, identity recorded not stopped.

Offline only. Uses the existing Stage 5.5 simulated-IO fixture for run_pk.
"""
import importlib.util
import sys

import pytest

from scripts import stage55_platform as s

PASSKEY_ENV = {
    'BSFUZZ_STAGE339_UNATTENDED': '1', 'BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED': '1',
    'BSFUZZ_STAGE339_FIXED_PASSKEY': '000000',  # synthetic test value only
    'BSFUZZ_PAIRING_TYPE': 'sc_passkey', 'BSFUZZ_PACKET_LAYER': '6', 'BSFUZZ_AUTO_DISCOVER': '1',
    'BSFUZZ_TARGET_NAME': 'ESP_BLE_SECURITY', 'BSFUZZ_PORT': '/dev/null',
}


def environment(monkeypatch, extra=None):
    for key, value in {**PASSKEY_ENV, 'BSFUZZ_XML_PATH': str(s.gen.XML),
                       'BSFUZZ_XML_SHA256': s.gen.XML_SHA, **(extra or {})}.items():
        monkeypatch.setenv(key, value)
    return s.pk_environment('/dev/null')


def test_policy_constant_is_supplementary():
    assert s.STATE_PROBE_POLICY == 'continue_record_partial'


def test_pk_environment_sets_policy_from_code(monkeypatch):
    monkeypatch.delenv('BSFUZZ_STATE_PROBE_POLICY', raising=False)
    assert environment(monkeypatch)['BSFUZZ_STATE_PROBE_POLICY'] == 'continue_record_partial'


def test_operator_override_refused(monkeypatch):
    with pytest.raises(ValueError, match='override refused'):
        environment(monkeypatch, {'BSFUZZ_STATE_PROBE_POLICY': 'stop_on_inconclusive'})


def stage55_fixture():
    spec = importlib.util.spec_from_file_location('stage55_fixture_for_56', s.ROOT/'tests/generation/test_stage55_platform.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('identities,expected', [
    (['unverified', 'correlated'], {'unverified': 1, 'correlated': 1}),
    ([None, None], {'not_recorded': 2}),
])
def test_identity_counts_recorded_and_run_continues(monkeypatch, tmp_path, identities, expected):
    plan, serial = stage55_fixture().fake_pk(monkeypatch, tmp_path, failed_ref=False, stop=False)
    def inspect(directory, *args):
        identity = identities[int(str(directory).rsplit('_', 1)[1]) - 1]  # deterministic per case
        out = dict(status='completed', attempted=True, source=None, coverage=None, native_host_coverage=None, reason=None)
        if identity is not None:
            out['device_identity'] = identity
        return out
    monkeypatch.setattr(s, 'inspect_pk_case', inspect)
    out = tmp_path/'run'
    campaign, _, _, rows = s.run_pk(plan, out, serial, '/dev/null')
    assert campaign['counts']['completed'] == 2          # unverified identity did not stop the run
    assert campaign['device_identity_counts'] == expected
    assert campaign['state_probe_policy'] == 'continue_record_partial'
    assert s.review_pk(out)[0] == campaign                # ledger re-verifies after JSON round trip
