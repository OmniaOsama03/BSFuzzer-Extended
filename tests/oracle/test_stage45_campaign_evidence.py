"""Synthetic artifact fixtures, never hardware/ground-truth certification."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from Oracle.adapters.campaign import CampaignEvidenceError, sha, read_campaign
from Oracle.adapters.campaign_exchange import (request_record, parse_request,
    parse_post_failure, observed_continuation, capture_post_failure)
from Oracle.adapters.campaign_validation import validate_campaign, rule_id
from Oracle.adapters.campaign_wire import record_rx
from test_stage41_campaign import campaign_folder, save, field_probe, state_probe, project, observation
from test_stage43_campaign_oracle import (replace_probe, record, frame, pc,
    DriverFixture, PacketFixture, fixture_approved, results, AA)

ROOT = Path(__file__).resolve().parents[2]
DRAFTS = ROOT / 'rules/round3/proposed'


def tx_request(sdu=b'\x01\x04\x00\x0d\x06\x01\x02'):
    value = request_record(frame(sdu), DriverFixture(), pc())
    return {'record': value, 'error': None}


def reseal(fixture, probe):
    folder, child, events, _, _ = fixture
    path = child / 'probe_result.json'
    save(path, probe)
    for event in events[1:]:
        event['probe_result_sha256'] = sha(path.read_bytes())
    (folder / 'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
    return folder


def exchange_fixture(fixture, response_flags=(1, 2), *, correlated=True, request=True,
                     capture_errors=0, extra_response=None):
    sdu = bytes([2, 4, 0, 13, 16, *response_flags])
    records = [record(sdu)]
    if extra_response is not None:
        records.append(record(bytes([2, 4, 0, 13, 16, *extra_response]), i=1))
    folder = replace_probe(fixture, records, correlated=correlated, errors=capture_errors)
    probe = json.loads((fixture[1] / 'probe_result.json').read_text())
    # No legacy failure event in this feature-exchange fixture.
    obs = observation()
    obs.update(outcome='matching_link_traffic_only_no_definitive_verdict',
               active_link_frames_received=len(records)+capture_errors,
               raw_frames_received=len(records)+capture_errors,
               oracle_rx_v1={'records': records, 'capture_errors': capture_errors})
    probe['observation'] = obs
    if request:
        probe['oracle_request_v1'] = tx_request()
        probe['packet_verification']['serialized_frame_sha256'] = probe['oracle_request_v1']['record']['frame_sha256']
    return reseal(fixture, probe)


@pytest.mark.parametrize('flags,expected', [((1,2),('PASS','PASS')), ((3,2),('FAIL','PASS')),
    ((1,3),('PASS','FAIL')), ((0,0),('PASS','PASS')), ((0x81,0x82),('PASS','PASS'))])
def test_observed_request_response_flags(campaign_folder,tmp_path,flags,expected):
    folder = exchange_fixture(campaign_folder, flags)
    approved = fixture_approved(tmp_path, [48,49])
    by = results(validate_campaign(folder, approved))
    for n, verdict in zip((48,49),expected):
        row = by[rule_id(n)]
        assert row['verdict'] == verdict
        assert row['occurrences'][0]['request_ref']['location'] == '/oracle_request_v1/record'
        assert row['occurrences'][0]['source_ref']['location'].endswith('/oracle_rx_v1/records/0')


@pytest.mark.parametrize('kwargs', [{'correlated':False}, {'request':False},
    {'capture_errors':1}, {'extra_response':(0,0)}])
def test_ambiguous_exchange_is_not_graded(campaign_folder,tmp_path,kwargs):
    folder = exchange_fixture(campaign_folder, **kwargs)
    approved = fixture_approved(tmp_path,[48,49])
    assert all(row['verdict']=='INCONCLUSIVE' for row in results(validate_campaign(folder,approved)).values())


@pytest.mark.parametrize('kind',['hash','mutation','wrong_token','bad_envelope'])
def test_request_integrity(kind):
    data=field_probe()
    envelope=tx_request()
    data[2]['oracle_request_v1']=envelope
    data[2]['packet_verification']['serialized_frame_sha256']=envelope['record']['frame_sha256']
    if kind=='hash':
        data[2]['packet_verification']['serialized_frame_sha256']='0'*64
    elif kind=='mutation':
        envelope=tx_request(b'\x01\x04\x00\x0d\x07\x01\x02')
        data[2]['oracle_request_v1']=envelope
        data[2]['packet_verification']['serialized_frame_sha256']=envelope['record']['frame_sha256']
    elif kind=='wrong_token':
        data=field_probe('public_key_x')
        data[2]['oracle_request_v1']=envelope
    else:
        envelope['unexpected']=True
    with pytest.raises(CampaignEvidenceError): project(data)


def test_state_request_capture_source_bound():
    data=state_probe()
    step=data[2]['steps'][0]
    step['oracle_request_v1']=tx_request()
    step['serialized_sha256']=step['oracle_request_v1']['record']['frame_sha256']
    trace=project(data)
    assert trace['steps'][0]['oracle_request_v1']==step['oracle_request_v1']
    assert trace['steps'][0]['sent_direction']=='host_tx'
    assert not trace['metadata']['air_delivery_verified']


def after_record(sdu=b'\x04'+b'\x00'*16, *, toggle=True, aa=AA):
    raw=bytearray(frame(sdu)); raw[4] |= (8 if toggle else 0)
    raw[:4]=aa.to_bytes(4,'little')
    context=pc(); context.access_address=aa
    return record_rx(raw,PacketFixture(sdu[0]),DriverFixture(),context,0,100)


def follow_envelope(after):
    return {'policy':'first_active_frame_after_failure_v1','max_seconds':.25,
            'raw_frames':int(after is not None),'active_frames':int(after is not None),
            'capture_errors':0,'record':after}


def terminal_fixture(fixture, after, *, correlated=True, original='peer_pairing_failed_observed'):
    folder=replace_probe(fixture,[record(b'\x05\x04',legacy=0)],legacy_reason=4,correlated=correlated)
    probe=json.loads((fixture[1]/'probe_result.json').read_text())
    probe['observation']['outcome']=original
    probe['observation']['oracle_post_failure_v1']=follow_envelope(after)
    return reseal(fixture,probe)


@pytest.mark.parametrize('code',[3,4,13])
def test_positive_terminal_continuation_only(campaign_folder,tmp_path,code):
    folder=terminal_fixture(campaign_folder,after_record(bytes([code])+b'\x00'*16))
    approved=fixture_approved(tmp_path,[33])
    result=results(validate_campaign(folder,approved))[rule_id(33)]
    assert result['verdict']=='FAIL'
    entry=result['occurrences'][0]
    assert entry['preceding_failure_ref']['location'].endswith('/oracle_rx_v1/records/0')
    assert entry['source_ref']['location'].endswith('/oracle_post_failure_v1/record')
    assert entry['capture']['later_frame_full_hash_rechecked'] is False


@pytest.mark.parametrize('kind',['silence','failure_retransmit','same_sn','other_address','security_request','unattributed','wrong_length'])
def test_ambiguous_terminal_evidence_never_passes(campaign_folder,tmp_path,kind):
    after={'silence':None,'failure_retransmit':after_record(b'\x05\x04',toggle=False),
           'same_sn':after_record(toggle=False),'other_address':after_record(aa=AA+1),
           'security_request':after_record(b'\x0b\x01'),'unattributed':after_record(),
           'wrong_length':after_record(b'\x04\x00')}[kind]
    folder=terminal_fixture(campaign_folder,after,correlated=kind!='unattributed')
    approved=fixture_approved(tmp_path,[33])
    assert results(validate_campaign(folder,approved))[rule_id(33)]['verdict']=='INCONCLUSIVE'


def test_terminal_capture_without_original_failure_rejected(campaign_folder):
    folder=terminal_fixture(campaign_folder,after_record(),original='recorded')
    with pytest.raises(CampaignEvidenceError,match='post-failure capture without'):
        read_campaign(folder)


def test_post_failure_capture_uses_receive_only():
    driver=DriverFixture(); driver.calls=0
    raw=bytearray(frame(b'\x04'+b'\x00'*16));raw[4]|=8
    def recv():
        driver.calls+=1
        return raw
    driver.raw_receive=recv
    class Decoded(PacketFixture):
        access_addr=AA
    tick=[0.0]
    def clock():
        tick[0]+=.01
        return tick[0]
    out=capture_post_failure(SimpleNamespace(driver=driver,packet_construction=pc()),
        lambda _:Decoded(4),clock=clock,clock_ns=lambda:0)
    assert driver.calls==1 and parse_post_failure(out)['command']=='pairing_random'


def test_no_request_capture_when_flag_off(monkeypatch):
    from Oracle.adapters.campaign_exchange import capture_request
    monkeypatch.delenv('BSFUZZ_ORACLE_RX_CAPTURE',raising=False)
    assert capture_request(None,None) is None


def test_original_rule_set_stays_at_102():
    assert len(list(DRAFTS.glob('*.json')))==102


def test_inventory_covers_all_102_rules():
    from scripts.review_stage45_evidence import audit
    result=audit()
    assert result['audited_requirements']==102
    assert result['campaign_evidence_contracts']==19
    assert result['excluded_from_current_capture_scope']==83
    assert result['one_sided_state_contracts']==1
    assert result['human_approved']==0 and not result['hardware_certified']


def test_post_failure_opt_in_preserves_original_observer_result(monkeypatch):
    from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import observe_after_one_send
    monkeypatch.setenv('BSFUZZ_ORACLE_RX_CAPTURE','1')
    class Decoded(PacketFixture):
        access_addr=AA
        def haslayer(self, layer):
            return layer == 'SM_Hdr' or (self.code==5 and layer=='SM_Failed') or (self.code==4 and layer=='SM_Random')
        def getfieldval(self, field):
            return 4 if field=='reason' else self.code
    def run(enabled):
        if enabled:
            monkeypatch.setenv('BSFUZZ_ORACLE_POST_FAILURE_CAPTURE','1')
        else:
            monkeypatch.delenv('BSFUZZ_ORACLE_POST_FAILURE_CAPTURE',raising=False)
        driver=DriverFixture(); driver.calls=0
        later=bytearray(frame(b'\x04'+b'\x00'*16));later[4]|=8
        frames=iter([frame(b'\x05\x04'),later])
        def read():
            driver.calls+=1
            return next(frames,None)
        driver.raw_receive=read
        tick=[0.0]
        def clock():
            tick[0]+=.01
            return tick[0]
        result=observe_after_one_send(SimpleNamespace(driver=driver,packet_construction=pc()),
            timeout_seconds=1,monotonic=clock,decode=lambda raw:Decoded(raw[10]))
        return result,driver.calls
    old,n1=run(False)
    new,n2=run(True)
    follow=new.pop('oracle_post_failure_v1')
    # The extra read happens only under an explicit flag, with the original
    # recorded outcome/counters unchanged. Timing of the original capture is
    # naturally different, so normalize only elapsed receive nanoseconds.
    old['oracle_rx_v1']['records'][0]['elapsed_ns']=0
    new['oracle_rx_v1']['records'][0]['elapsed_ns']=0
    assert old==new and n1==1 and n2==2
    assert parse_post_failure(follow)['command']=='pairing_random'
