"""Synthetic campaign fixtures exercise the exact new contracts and artifact gates."""
import json
from pathlib import Path
import pytest
from Oracle.adapters.campaign import read_campaign, CampaignEvidenceError
from Oracle.adapters.campaign_validation import validate_campaign, _contract_map, contract_digest, rule_id
from test_stage41_campaign import campaign_folder, project, field_probe, observation
from test_stage43_campaign_oracle import record, results
from test_stage45_campaign_evidence import exchange_fixture, tx_request, reseal

ROOT=Path(__file__).resolve().parents[2]
DRAFTS=ROOT/'rules/reviewed/proposed'


def with_sc_command(fixture, n, *, request_auth=13, response_auth=13, correlated=True,
                    duplicate_response=False, include_command=True, failure_before=False):
    exchange_fixture(fixture, correlated=correlated)
    probe=json.loads((fixture[1]/'probe_result.json').read_text())
    tx=tx_request(bytes([1,4,0,request_auth,6,1,2]))
    probe['oracle_request_v1']=tx
    probe['packet_verification']['serialized_frame_sha256']=tx['record']['frame_sha256']
    records=[record(bytes([2,4,0,response_auth,16,1,2]))]
    if duplicate_response:
        records.append(record(bytes([2,4,0,response_auth,16,1,2]),i=len(records)))
    layers=[]
    if failure_before:
        records.append(record(b'\x05\x04',i=len(records),legacy=0)); layers.append('SM_Failed')
    if include_command:
        code=12 if n==63 else 13
        legacy=len(layers) if code==13 else None
        records.append(record(bytes([code])+bytes(64 if code==12 else 16),i=len(records),legacy=legacy))
        if code==13: layers.append('SM_DHKey_Check')
    obs=observation(*layers,reason=4)
    obs.update(active_link_frames_received=len(records),raw_frames_received=len(records),oracle_rx_v1={'records':records,'capture_errors':0})
    probe['observation']=obs
    return reseal(fixture,probe)


@pytest.mark.parametrize('n',[63,64])
@pytest.mark.parametrize('request_auth,response_auth,want',[(13,13,'PASS'),(5,13,'FAIL'),(13,5,'FAIL')])
def test_sc_command_against_observed_exchange(campaign_folder,n,request_auth,response_auth,want):
    folder=with_sc_command(campaign_folder,n,request_auth=request_auth,response_auth=response_auth)
    out=validate_campaign(folder,DRAFTS,diagnostic=True,reviewed=True)
    row=results(out)[rule_id(n)]
    assert row['verdict']==want
    assert row['occurrences'][0]['request_ref']['location'].endswith('/oracle_request_v1/record')
    assert row['occurrences'][0]['response_ref']['location'].endswith('/oracle_rx_v1/records/0')
    assert out['contract_count']==21 and out['rule_count']==100
    assert out['final_experiment_ready'] is False


@pytest.mark.parametrize('kwargs',[{'correlated':False},{'duplicate_response':True},{'include_command':False},{'failure_before':True}])
def test_ambiguous_or_absent_state_evidence_abstains(campaign_folder,kwargs):
    folder=with_sc_command(campaign_folder,63,**kwargs)
    assert results(validate_campaign(folder,DRAFTS,diagnostic=True,reviewed=True))[rule_id(63)]['verdict']=='INCONCLUSIVE'


def prefix_fixture():
    data=field_probe('public_key_x')
    probe=data[2]
    tx=tx_request(b'\x01\x04\x00\x0d\x10\x01\x02')
    probe['oracle_prefix_exchange_v1']={'request':tx,'serialized_sha256':tx['record']['frame_sha256'],
                                        'response':record(b'\x02\x04\x00\x0d\x10\x01\x02')}
    probe['prefix_receive_diagnostics']=[{'step':'pairing_request_pkt','expected':'SM_Pairing_Response',
        'outcome':'expected_received','elapsed_ms':1,'received_frames':1,'observed_layers':{'SM_Pairing_Response':1}}]
    return data


def test_prefix_exchange_is_rechecked_not_method_inference():
    trace=project(prefix_fixture())
    assert 'oracle_prefix_exchange_v1' in trace['metadata']
    assert trace['metadata']['negotiated_pairing_method'] is None
    assert trace['metadata']['history_complete'] is False
    assert trace['metadata']['air_delivery_verified'] is False


@pytest.mark.parametrize('defect',['hash','counter','missing_diagnostic','second_response','other_link'])
def test_prefix_exchange_source_conflict_rejected(defect):
    data=prefix_fixture(); probe=data[2]; capture=probe['oracle_prefix_exchange_v1']
    if defect=='hash':capture['serialized_sha256']='f'*64
    elif defect=='counter':probe['prefix_receive_diagnostics'][0]['received_frames']=0
    elif defect=='missing_diagnostic':probe['prefix_receive_diagnostics']=[]
    elif defect=='second_response':probe['prefix_receive_diagnostics'][0]['observed_layers']['SM_Pairing_Response']=2
    else:capture['response']['active_access_address']+=1
    with pytest.raises(CampaignEvidenceError):project(data)


def test_exact_new_contract_hashes_and_old_collection_preserved():
    old=_contract_map(); new=_contract_map(reviewed=True)
    assert len(old)==19 and len(new)==21
    for rid,c in new.items():
        r=json.loads((DRAFTS/(rid+'.json')).read_text())
        assert contract_digest(r)==c['rule_sha256']
    assert new[rule_id(33)]['rule_sha256']!=old[rule_id(33)]['rule_sha256']


def test_reviewed_draft_cannot_enter_approved_campaign(campaign_folder):
    folder=with_sc_command(campaign_folder,63)
    with pytest.raises(CampaignEvidenceError,match='approval gate'):
        validate_campaign(folder,DRAFTS,reviewed=True)


def test_reviewed_terminal_contract_preserves_positive_failure(campaign_folder):
    from test_stage45_campaign_evidence import terminal_fixture, after_record
    folder=terminal_fixture(campaign_folder,after_record())
    out=validate_campaign(folder,DRAFTS,diagnostic=True,reviewed=True)
    assert results(out)[rule_id(33)]['verdict']=='FAIL'


def test_reviewed_terminal_contract_silence_not_pass(campaign_folder):
    from test_stage45_campaign_evidence import terminal_fixture
    folder=terminal_fixture(campaign_folder,None)
    out=validate_campaign(folder,DRAFTS,diagnostic=True,reviewed=True)
    assert results(out)[rule_id(33)]['verdict']=='INCONCLUSIVE'
