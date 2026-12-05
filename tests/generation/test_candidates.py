import json
from pathlib import Path

import pytest

from srcs.Generation import candidates as c
from scripts import stage5_generate as cli


def field(value='aB', name='max_key_size'):
    return [c.FIELD_PACKET, c.FIELD_LAYER, name, value]


def state(path=None, target=None):
    return {'packet_name': target or c.BASE_PATH[-1], 'path': path or ','.join(c.BASE_PATH)}


@pytest.mark.parametrize('value', ['00', '01', '7f', '80', 'FF', 'aB'])
@pytest.mark.parametrize('name', c.FIELDS)
def test_exact_field_bytes_and_preview(value, name):
    raw = field(value, name)
    row = c.candidate('template', 1, 'field', 1, raw)
    assert row['status'] == 'static_eligible'
    assert row['payload']['value_hex'] == value
    assert row['raw'] == raw and row['execution_authorized'] is False
    assert c.preview_legacy([row])['field_preview'][c.FIELD_PACKET] == [raw]


@pytest.mark.parametrize('value,expected', [('0', 'rejected'), ('0x01', 'rejected'),
    (' 01', 'rejected'), ('01 02', 'rejected'), ('gg', 'rejected'),
    ('0001', 'ineligible'), ('ffff', 'ineligible'), ('', 'rejected')])
def test_no_hex_repair(value, expected):
    raw = field(value)
    row = c.candidate('direct_llm', 2, 'field', 1, raw)
    assert row['status'] == expected and row['raw'] == raw
    assert c.preview_legacy([row])['field_preview'] == {}


@pytest.mark.parametrize('raw', [None, 1, {}, [], ['x'], ['x', 'y', 'z', 1],
                                ['x', 'y', 'z', '00', 'extra']])
def test_malformed_field(raw):
    row = c.candidate('direct_llm', 2, 'field', 1, raw)
    assert row['status'] == 'rejected' and row['raw'] == raw


def test_outside_scope_and_source_key_mismatch():
    assert c.classify('field', field(name='not_a_field'))[0] == 'ineligible'
    assert c.classify('field', field(), 'different_key')[1] == 'source_packet_key_mismatch'
    raw = field(); raw[1] = 'BTLE_DATA'
    assert c.classify('field', raw)[0] == 'ineligible'


def test_state_exact_order_duplicates_and_legacy_key_order():
    tokens = list(c.BASE_PATH) + [c.BASE_PATH[-1]]
    raw = {'path': ','.join(tokens), 'packet_name': tokens[-1]}
    a = c.candidate('template', 1, 'state', 1, raw)
    b = c.candidate('template', 1, 'state', 2, raw)
    assert a['payload']['steps'] == tokens
    assert a['case_sha256'] == b['case_sha256'] and a['candidate_id'] != b['candidate_id']
    preview = c.preview_legacy([a, b])
    assert preview['state_preview'] == [raw, raw]
    assert list(preview['state_preview'][0]) == ['packet_name', 'path']
    assert c.counts([a, b])['state']['duplicate_exact_eligible_occurrences'] == 1


@pytest.mark.parametrize('tokens,target,reason', [
    (['ll_feature_req_pkt'], 'smp_pairing_request_pkt', 'target_not_in_sequence'),
    (['ll_fake_pkt'], 'll_fake_pkt', 'unrecognized_original_state_token'),
    (['smp_pairing_public_key_pkt'], 'smp_pairing_public_key_pkt', 'requires_unmapped_passkey_crypto_or_phase3_state'),
    (['ll_enc_req_pkt'], 'll_enc_req_pkt', 'requires_encrypted_link_state_not_in_original_prefix'),
    (['ll_terminate_ind_pkt', 'll_feature_req_pkt'], 'll_terminate_ind_pkt', 'seed_continues_after_terminating_or_link_changing_control'),
    (['ll_feature_req_pkt'] * 21, 'll_feature_req_pkt', 'state_path_exceeds_selected_max_steps'),
    (['ll_feature_req_pkt', ''], 'll_feature_req_pkt', 'invalid_state_token_encoding'),
    (['ll_feature_req_pkt', ' ll_length_req_pkt'], 'll_feature_req_pkt', 'invalid_state_token_encoding'),
])
def test_state_screen(tokens, target, reason):
    raw = state(','.join(tokens), target)
    row = c.candidate('direct_llm', 3, 'state', 1, raw)
    assert row['reason'] == reason and row['status'] != 'static_eligible'
    assert row['raw'] == raw and row['payload']['steps'] == tokens


@pytest.mark.parametrize('raw', [None, [], {}, {'packet_name': 'a'},
    {'packet_name': 'a', 'path': ['a']}, {'packet_name': 'a', 'path': 'a', 'extra': 1}])
def test_malformed_state(raw):
    assert c.classify('state', raw)[0] == 'rejected'


def test_identity_independent_of_generator_and_seed_but_not_mutation():
    a = c.candidate('template', 1, 'field', 1, field())
    b = c.candidate('direct_llm', 2, 'field', 1, field())
    other = c.candidate('template', 1, 'field', 2, field('ac'))
    assert a['case_sha256'] == b['case_sha256'] != other['case_sha256']


def test_tampered_candidate_fails_preview():
    row = c.candidate('template', 1, 'field', 1, field())
    row['payload']['value_hex'] = '00'
    with pytest.raises(ValueError, match='differs'):
        c.preview_legacy([row])


def test_original_full_inventory_preserved():
    field_path, state_path, _ = cli.source_paths()
    original_fields = json.loads(field_path.read_text())
    original_states = json.loads(state_path.read_text())
    rows, provenance = cli.original_inventory(1)
    field_rows = [r for r in rows if r['branch'] == 'field']
    state_rows = [r for r in rows if r['branch'] == 'state']
    assert [(r['source_key'], r['raw']) for r in field_rows] == [
        (key, raw) for key, group in original_fields.items() for raw in group]
    assert [r['raw'] for r in state_rows] == original_states
    assert len(field_rows) == 3523 and len(state_rows) == 350
    counts = c.counts(rows)
    assert counts['field']['static_eligible'] == 82
    assert counts['state']['static_eligible'] == 90
    assert provenance['generation_cost_historical_usd'] is None
    assert all(not r['execution_authorized'] for r in rows)
    assert cli.verify_scope()['xml_sha256_canonical_lf'] == cli.XML_SHA


def test_scope_checks_reject_changed_xml(tmp_path, monkeypatch):
    altered = tmp_path / 'xml'; altered.write_bytes(cli.XML.read_bytes() + b' ')
    monkeypatch.setattr(cli, 'XML', altered)
    with pytest.raises(ValueError, match='XML content mismatch'):
        cli.verify_scope()


def test_preview_orders_field_then_state_and_rejects_duplicate_identity():
    a = c.candidate('template', 1, 'state', 1, state())
    b = c.candidate('template', 1, 'field', 1, field())
    assert c.preview_legacy([a, b])['included_candidate_ids'] == [b['candidate_id'], a['candidate_id']]
    with pytest.raises(ValueError, match='duplicate occurrence'):
        c.preview_legacy([a, a])
