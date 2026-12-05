"""Development verification tests: actual frozen plan, mocked transport, no BLE/API."""
import json
from pathlib import Path
import httpx
import pytest

from Comparison.pilot_usage import TransportAudit,UsageBudgetExceeded,summarize
from Comparison.inputs import write_json,write_rows,load_json,read_rows
from scripts import stage49_verification as pilot
from BSFuzz.srcs.Bug_Verification import Validation


@pytest.fixture(scope='module')
def planned(tmp_path_factory):
    path=tmp_path_factory.mktemp('stage49')/'work'
    with pytest.MonkeyPatch.context() as m:
        m.delenv('BSFUZZ_XML_PATH',raising=False)
        m.delenv('BSFUZZ_XML_SHA256',raising=False)
        pilot.plan(path)
    return path


def test_real_frozen_original_plan(planned,monkeypatch):
    monkeypatch.delenv("BSFUZZ_XML_PATH",raising=False)
    monkeypatch.delenv("BSFUZZ_XML_SHA256",raising=False)
    sel=pilot.verify_plan(planned)
    manifest=load_json(planned/'passkey_manifest.json')
    assert sel['pk_count']==4 and sel['jw_count']==2
    assert [c['target'] for c in manifest['cases'][:3]]==['request_key_size','random','dhkey_check']
    assert manifest['cases'][1]['round_1_based']==20
    assert manifest['cases'][3]['kind']=='original_state_early'
    assert list(load_json(planned/'jw_fields.json'))==['pairing_request_pkt']
    assert pilot.file_hash(planned/'reviewed.xml')==pilot.XML_SHA


def test_plan_tamper(planned,tmp_path,monkeypatch):
    import shutil
    other=tmp_path/'work';shutil.copytree(planned,other)
    (other/'jw_fields.json').write_text('{}')
    with pytest.raises(ValueError,match='file changed'):
        pilot.verify_plan(other)


def test_transport_request_and_embedding_counts():
    def handler(req):
        if req.url.path.endswith('embeddings'):
            return httpx.Response(200,json={'model':'text-embedding-3-small','usage':{'prompt_tokens':50,'total_tokens':50}})
        return httpx.Response(200,json={'model':'gpt-4.1-mini-2025-04-14','usage':{'prompt_tokens':100,'completion_tokens':10,'total_tokens':110}})
    a=TransportAudit(2)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client,a.observe():
        assert client.post('https://api.openai.com/v1/chat/completions',json={'secret':'not persisted'}).status_code==200
        assert client.post('https://api.openai.com/v1/embeddings').status_code==200
        with pytest.raises(UsageBudgetExceeded):client.post('https://api.openai.com/v1/chat/completions')
    rates,_=pilot.load_prices(pilot.ROOT/'config/stage49_pilot_prices.json')
    s=summarize(a.events,rates)
    assert s['generation_requests']==s['embedding_requests']==1 and a.blocked==1
    assert s['reported_total_tokens']==160 and s['all_observed_responses_reported_usage']
    assert s['observed_token_cost_usd']==pytest.approx((100*.4+10*1.6+50*.02)/1e6)
    assert 'secret' not in json.dumps(a.events)


@pytest.mark.parametrize('mode',['missing','invalid','http_error','exception','stream'])
def test_missing_usage_is_not_zero_or_billed(mode):
    def handler(req):
        if mode=='exception':raise httpx.ConnectError('fixture')
        if mode=='http_error':return httpx.Response(429,json={'error':'fixture'})
        if mode=='stream':return httpx.Response(200,stream=httpx.ByteStream(b'event: example'))
        return httpx.Response(200,json={'model':'gpt-4.1-mini','usage':{} if mode=='missing' else {'prompt_tokens':5,'completion_tokens':2,'total_tokens':99}})
    audit=TransportAudit(1)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client,audit.observe():
        req=client.build_request('POST','https://api.openai.com/v1/chat/completions')
        if mode=='exception':
            with pytest.raises(httpx.ConnectError):client.send(req)
        else:
            response=client.send(req,stream=mode=='stream');response.close()
    s=summarize(audit.events,{'gpt-4.1-mini':{'input':.4,'output':1.6}})
    assert s['responses_with_missing_usage']==1 and s['observed_token_cost_usd'] is None
    assert not s['all_observed_responses_reported_usage']


def test_wrong_endpoint_blocked_before_network():
    def handler(req):raise AssertionError('unexpected request')
    a=TransportAudit(1)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client,a.observe():
        with pytest.raises(UsageBudgetExceeded):client.post('https://example.com/v1/chat/completions')
    assert not a.events and a.blocked==1


def test_serial_delta_truncation(tmp_path):
    p=tmp_path/'serial.log';p.write_bytes(b'oldnew')
    assert pilot.read_delta(p,3)==b'new'
    with pytest.raises(ValueError):pilot.read_delta(p,7)


def fixture_sources(work):
    """Synthetic native records exercising real parser (never hardware claims)."""
    sources=[]
    for mode,count in [('just_works',2),('passkey_entry',4)]:
        records=[]
        for n in range(count):
            field=n%2==0
            records.append({'base_path':'(pairing_request_pkt)','outputs':'(empty)' if field else '(pairing_response_pkt)',
                'mutation':'pairing_request_pkt,SM_Pairing_Request,max_key_size,07' if field else 'll_unknown_rsp_pkt',
                'fuzz_result':'empty' if field else None})
        path=work/(mode+'.jsonl');write_rows(path,records)
        sources.append({'kind':'semfuzz','path':str(path),'pairing':mode,'configuration':mode,'seed':72311,'run_id':mode,'partition':'development'})
    write_json(work/'sources.json',{'format':'paired-sources-1','sources':sources})


def test_paired_pilot_actual_pipeline_mock_transport(tmp_path,monkeypatch):
    fixture_sources(tmp_path)
    monkeypatch.setenv('OPENAI_API_KEY','test-only-not-an-api-key')
    def agent(record,line_no,**kwargs):
        def handler(req):
            return httpx.Response(200,json={'model':'gpt-4.1-mini-2025-04-14','usage':{'prompt_tokens':10,'completion_tokens':1,'total_tokens':11}})
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            client.post('https://api.openai.com/v1/chat/completions')
        return {'status':'parsed','test_id':kwargs['source_id']+':'+str(line_no),
                'raw_judgment':'Correct','usage':{'total_tokens':11,'successful_requests':1},
                'parsed_output':({'Mutation':record['mutation'],'actual_response':record['fuzz_result'],'Judgment':'Correct'}
                    if record['fuzz_result'] is not None else {'Packet':record['mutation'],'Input':record['base_path'],'Output':record['outputs'],'Conclusion':'Correct'})}
    monkeypatch.setattr(Validation,'evaluate_one',agent)
    result=pilot.run_pilot(tmp_path,10,pilot.ROOT/'config/stage49_pilot_prices.json',live=True)
    assert result['cases']==6 and not result['accuracy_computed']
    assert result['empty_definitive_native_guarded']==3
    assert result['projected_by_group']=={'just_works/field':1,'just_works/state':1,'passkey_entry/field':2,'passkey_entry/state':2}
    assert result['common_reviewed_scopes']==0 and result['definitive_target_verdicts']==0
    assert result['hardware_evidence_rechecked']==0 and not result['jw_reference_reviewed']
    trans=load_json(tmp_path/'live/transport_summary.json')
    assert trans['observed_requests']==6 and trans['reported_total_tokens']==66
    assert len(read_rows(tmp_path/'live/evidence_audit.jsonl'))==6
    assert all(r['transport']['callback_generation_requests_match'] for _,r in read_rows(tmp_path/'live/transport_usage.jsonl'))


def test_oracle_only_never_calls_model(tmp_path,monkeypatch):
    fixture_sources(tmp_path)
    def fail(*a,**kw):raise AssertionError('model called during oracle-only pilot')
    monkeypatch.setattr(Validation,'evaluate_one',fail)
    result=pilot.run_pilot(tmp_path,10,live=False)
    assert not result['accuracy_computed'] and result['llm_statuses']=={'not_run_oracle_only':6}
    assert load_json(tmp_path/'oracle_only/transport_summary.json')['observed_requests']==0
