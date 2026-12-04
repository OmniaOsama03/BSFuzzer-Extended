"""Synthetic wire/serial evidence fixtures; not physical hardware verification."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from Oracle.adapters.campaign_timeline import (Timeline,frame,baseline_frame,exchanges,
    scoped_sequences,validate_journal,begin,mark,finish,FLAG,TIMELINE_RULES)
from Oracle.adapters.campaign_timeline_eval import contexts,evaluate_timeline
from Oracle.adapters.campaign_validation import validate_campaign,rule_id,_timeline_contract_map,contract_digest
from Oracle.adapters.campaign import CampaignEvidenceError,read_campaign
from Oracle.evaluator import evaluate
from test_stage41_campaign import campaign_folder
from test_stage43_campaign_oracle import results,replace_probe
from test_stage45_campaign_evidence import exchange_fixture,reseal
ROOT=Path(__file__).resolve().parents[2]; DRAFTS=ROOT/'rules/reviewed/proposed'
AA=0x12345678

def raw(sdu=None, *, seq=0, ack=0, aa=AA, control=None):
    if control is not None: llid=3; body=bytes([control])
    elif sdu is None: llid=1; body=b''
    else: llid=2; body=len(sdu).to_bytes(2,'little')+b'\x06\x00'+sdu
    return aa.to_bytes(4,'little')+bytes([llid|(seq<<3)|(ack<<2),len(body)])+body+b'\x11\x22\x33'

def feature(code,auth=13): return bytes([code,4,0,auth,6 if code==1 else 16,1,2])

def add_pair(j,code,n,*,auth=13,ack_ok=True,echo=True):
    seq=n%2; count=65 if code==12 else 17
    tx=feature(1,auth) if code==1 else bytes([code])+bytes([n+1])*(count-1)
    rx=feature(2,auth) if code==1 else bytes([code])+bytes([n+100])*(count-1)
    j.record('host_send',raw(tx))
    if echo: j.record('tx_echo',raw(tx,seq=seq))
    j.record('rx',raw(rx,seq=seq,ack=(1-seq if ack_ok else seq)))
    return raw(tx),raw(rx)

def journal(rounds, target_code, *, auth=13):
    j=Timeline(AA,baseline_frame(raw()))
    # The three initial LL controls must not prevent pairing observation.
    for code in (12,8,20):
        j.record('host_send',raw(control=code))
    codes=[1,12]+[c for _ in range(rounds) for c in (3,4)]
    # Random-target case includes the strict Confirm exchange of that round.
    if target_code==4: codes.append(3)
    if target_code==1: codes=[]
    for n,code in enumerate(codes):
        add_pair(j,code,n,auth=auth)
        if code==4: j.add('round_verified',(n-1)//2)
    j.add('target',True)
    tx,rx=add_pair(j,target_code,len(codes),auth=auth)
    return j.snapshot(),tx,rx,codes

def fake_trace(rounds,target_code,auth=13):
    j,tx,rx,codes=journal(rounds,target_code,auth=auth)
    from Oracle.adapters.campaign_timeline import digest
    names={1:('pairing_request_pkt','SM_Pairing_Response'),12:('pairing_public_key_pkt','SM_Public_Key'),3:('pairing_confirm_pkt','SM_Confirm'),4:('pairing_random_pkt','SM_Random'),13:('pairing_dhkey_check_pkt','SM_DHKey_Check')}
    diag=[{'step':names[c][0],'expected':names[c][1],'outcome':'expected_received','observed_layers':{names[c][1]:1}} for c in codes]
    return {'trace_format':'0.1','source':{'kind':'campaign_probe','file':'synthetic-fixture','line':1},
            'metadata':{'probe_sha256':'a'*64,'oracle_timeline_v1':j,'oracle_timeline_target_hashes':[digest(tx)],
                        'host_checkpoints':{'prefix_verified_rounds_reported':rounds,'prefix_receive_diagnostics':diag},
                        'device_identity':{'recorded_identity_correlation':True,'independent_serial_bytes_rechecked':True,'event_kind':'application_connected'}},
            'mutation':{'kind':'field','packet':names[target_code][0]},'steps':[{'observation':{},'sent':names[target_code][0]}]}

def evaluate_one(trace,n):
    rule=json.loads((DRAFTS/(rule_id(n)+'.json')).read_text())
    return evaluate_timeline({'original_manifest_rechecked':True},trace,rule)

@pytest.mark.parametrize('rounds,code,n',[(1,3,5),(1,4,6),(20,13,7),(20,13,31),(0,1,21)])
def test_target_positive(rounds,code,n):
    target,prefix=evaluate_one(fake_trace(rounds,code),n)
    assert len(target)==1 and target[0]['verdict']=='PASS'
    assert target[0]['evidence_scope']=='mutation_target' and not target[0]['full_history_established']
    assert target[0]['link_ack_refs']

@pytest.mark.parametrize('n',[4,5,6,21])
def test_reference_pass_never_credited_to_mutant(n):
    target,prefix=evaluate_one(fake_trace(1,3),n)
    if n!=5: assert not target
    assert prefix and all(x['verdict']=='PASS' and x['evidence_scope']=='unmutated_reference_prefix' for x in prefix)

def test_association_violation_is_reference_only():
    target,prefix=evaluate_one(fake_trace(1,3,auth=9),22)
    assert not target and len(prefix)==1 and prefix[0]['verdict']=='FAIL'

@pytest.mark.parametrize('defect',['missing_echo','no_ack','echo_payload','missing_baseline','errors','stale_ack','wrong_target_hash','wrong_round','no_diagnostics','uncorrelated','other_link'])
def test_ambiguous_evidence_abstains(defect):
    trace=fake_trace(1,3); data=trace['metadata']['oracle_timeline_v1']; events=data['events']
    target=next(i for i,e in enumerate(events) if e['direction']=='target')
    if defect=='missing_echo': del events[target+2]
    elif defect=='no_ack': events[target+3]['value']=frame(raw(b'\x03'+bytes([105])*16,seq=0,ack=0))
    elif defect=='echo_payload': events[target+2]['value']=frame(raw(b'\x03'+b'x'*16,seq=0))
    elif defect=='missing_baseline': del events[0]
    elif defect=='errors': data['capture_errors']=1
    elif defect=='stale_ack': events[target+2]['value']=frame(raw(b'\x03'+bytes([5])*16,seq=1))
    elif defect=='wrong_target_hash': trace['metadata']['oracle_timeline_target_hashes']=['0'*64]
    elif defect=='wrong_round': trace['metadata']['host_checkpoints']['prefix_verified_rounds_reported']=2
    elif defect=='no_diagnostics': trace['metadata']['host_checkpoints']['prefix_receive_diagnostics']=[]
    elif defect=='uncorrelated': trace['metadata']['device_identity']['independent_serial_bytes_rechecked']=False
    else: trace['steps'][0]['observation']['oracle_rx_v1']={'records':[{'active_access_address':AA+1}]}
    targets,_=evaluate_one(trace,5)
    assert not targets or all(x['verdict'] not in ('PASS','FAIL') for x in targets)

@pytest.mark.parametrize('defect',['header','safe_fields','safe_crc','unknown_direction','late_baseline','double_target','other_address'])
def test_journal_structure_rechecked(defect):
    data,_,_,_=journal(1,3)
    first=next(e for e in data['events'] if e['direction']=='host_send' and e['value']['kind']=='smp')
    if defect=='header': first['value']['header']='00'
    elif defect=='safe_fields': first['value']['safe_body']='00'*11
    elif defect=='safe_crc': first['value']['safe_crc']='ffffff'
    elif defect=='unknown_direction': first['direction']='invented'
    elif defect=='late_baseline': data['events'].append(deepcopy(data['events'][0]))
    elif defect=='double_target': data['events'].append({'direction':'target','value':True})
    else: first['value']=frame(raw(feature(1),aa=AA+1))
    with pytest.raises(ValueError): validate_journal(data)

def test_duplicate_payload_not_a_completed_round():
    data,_,_,_=journal(2,3)
    pairs,markers,_=exchanges(data)
    pairs[5]['rx']['payload_sha256']=pairs[3]['rx']['payload_sha256']
    p,m=scoped_sequences(pairs,markers)
    assert len(m)==1

def test_capture_redacts_crypto_and_stops_on_encryption():
    j=Timeline(AA,baseline_frame(raw()))
    j.record('rx',raw(b'\x03'+b'\xab'*16))
    record=j.events[-1]['value']
    assert record['safe_body'] is None and record['safe_crc'] is None and 'ab'*16 not in json.dumps(record)
    j.record('host_send',raw(control=3)); before=len(j.events)
    j.record('rx',raw(feature(2)))
    assert len(j.events)==before and j.stopped

def test_disabled_capture_does_not_require_driver(monkeypatch):
    monkeypatch.delenv(FLAG,raising=False)
    sul=SimpleNamespace(); trace={}
    begin(sul);mark(sul,'target',True);finish(sul,trace)
    assert trace=={}

def test_registry_and_generic_gate():
    contracts=_timeline_contract_map()
    assert len(contracts)==7 and set(contracts)=={rule_id(n) for n in TIMELINE_RULES}
    t=contexts(fake_trace(1,3),5)[0][0]
    r=json.loads((DRAFTS/(rule_id(5)+'.json')).read_text())
    assert evaluate(t,[r],'recorded')['verdict']=='INCONCLUSIVE'

def test_campaign_adapter_real_path_synthetic_artifacts(campaign_folder):
    folder=exchange_fixture(campaign_folder)
    probe=json.loads((campaign_folder[1]/'probe_result.json').read_text())
    j,tx,rx,_=journal(0,1)
    # Fixture's retained RX uses a different header, so disable that redundant
    # source here rather than fabricating an agreement between two captures.
    probe['observation'].pop('oracle_rx_v1')
    probe['oracle_timeline_v1']=j
    assert probe['packet_verification']['serialized_frame_sha256']==frame(tx)['frame_sha256']
    reseal(campaign_folder,probe)
    report=validate_campaign(folder,DRAFTS,diagnostic=True,reviewed=True,timeline=True)
    assert report['contract_count']==28 and report['rule_count']==100
    assert results(report)[rule_id(21)]['verdict']=='PASS'
    assert report['timeline_capture_hardware_verified'] is False
    assert report['final_experiment_ready'] is False
    assert validate_campaign(folder,DRAFTS,diagnostic=True,reviewed=True)['contract_count']==21
