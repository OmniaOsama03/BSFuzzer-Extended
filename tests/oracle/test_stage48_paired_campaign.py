"""Exercise actual Stage 4.7 artifact reader and contract evaluator through paired runner."""
import json
from pathlib import Path
import pytest
from Comparison.inputs import ROOT,write_json,write_rows,read_rows,load_cases,campaign_llm_view
from Comparison.runner import prepare,execute
from test_stage41_campaign import campaign_folder
from test_stage45_campaign_evidence import exchange_fixture

FIELD=ROOT/'result/log_file/Esp32/answer_result1_converted.json'
STATE=ROOT/'result/log_file/Esp32/answer_result2.json'


def test_campaign_integration_and_asymmetric_projection(campaign_folder,tmp_path):
    folder=exchange_fixture(campaign_folder)
    cfg=tmp_path/'sources.json'
    write_json(cfg,{'format':'paired-sources-1','sources':[{'kind':'campaign','path':str(folder),'pairing':'passkey_entry',
        'configuration':'passkey_entry','seed':72311,'run_id':'pk1','partition':'development'}]})
    cases=load_cases(cfg);assert len(cases)==1
    rec=cases[0]['llm_record'];assert 'SM_Pairing_Response' in rec['fuzz_result'] and 'max_key_size: 0x10' in rec['fuzz_result']
    assert cases[0]['info']['projection_losses']
    inv=tmp_path/'inventory';prepare(cfg,FIELD,STATE,inv)
    scopes=[r for _,r in read_rows(inv/'scope_template.jsonl')]
    scopes[0].update(decision='include',objective_id='fixture',objective='synthetic requirement test',rule_ids=['RULE-R1-001'],
        evidence_class='asymmetric',reviewer='synthetic fixture',rationale='test mechanics only')
    scope=tmp_path/'scopes';write_rows(scope,scopes)
    result=execute(cfg,FIELD,STATE,tmp_path/'run',scopes_path=scope,mode='mock',evaluator=lambda *a,**kw:{'status':'parsed','raw_judgment':'Correct'})[0]
    assert result['oracle']['verdict']=='PASS' and len(result['oracle']['raw']['rule_results'])==100
    assert result['scope']['evidence_class']=='asymmetric'
    assert result['oracle']['raw']['session_verdict']=='INCONCLUSIVE'


def test_unknown_observation_not_fabricated_as_empty():
    trace={'mutation':{'kind':'state','packet':'pairing_request_pkt'},'steps':[{'sent':'pairing_request_pkt','received':[],
        'observation':{'scope':'no_ordered_protocol_events'}}]}
    view,losses=campaign_llm_view(trace)
    assert view is None and 'missing_ordered_or_plaintext_observations' in losses


def test_state_projection_includes_raw_only_feature_exchange(campaign_folder):
    from Oracle.adapters.campaign import read_campaign
    folder=exchange_fixture(campaign_folder)
    trace=read_campaign(folder)['cases'][0]['trace']
    trace['mutation']={'kind':'state','packet':'pairing_request_pkt'}
    view,losses=campaign_llm_view(trace)
    assert view['outputs']=='(pairing_response_pkt)' and view['fuzz_result'] is None
    trace['steps'][0]['observation']['oracle_rx_v1']['records']=[]
    view,losses=campaign_llm_view(trace)
    assert view is None and 'unknown_response_not_empty' in losses
