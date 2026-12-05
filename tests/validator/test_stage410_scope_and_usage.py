"""Regression tests for the actual Stage 4.10 review defects; no radio or API."""
import copy
import json
from pathlib import Path
from types import ModuleType
import sys
import pytest
import httpx

from Comparison.scope_audit import common_trace, output_identity, candidates, observed_context
from Comparison.pilot_usage import TransportAudit, summarize, reconcile, UsageBudgetExceeded
from Comparison.inputs import ROOT, frozen_rules
from Oracle.adapters.semfuzz import normalize_semfuzz_record
from Oracle.rules import load_rules


def case(branch='field', empty=False):
    rec={'base_path':'(ll_feature_req_pkt),(pairing_request_pkt)',
         'outputs':'(ll_feature_rsp_pkt),'+('(empty)' if empty else '(pairing_response_pkt)'),
         'mutation':'pairing_request_pkt,SM_Pairing_Request,max_key_size,10' if branch=='field' else 'pairing_request_pkt',
         'fuzz_result':'empty' if empty else 'Total response packets number: 1\n\nThe 1 packet name: SM_Pairing_Response\n  max_key_size: 0x10'}
    t=normalize_semfuzz_record(rec,'fixture',1)
    return {'info':{'branch':branch,'source_kind':'semfuzz','source_number':1,'case_id':'fixture:1',
                    'pairing':'just_works','configuration':'just_works','trace_sha256':'fixture','status':'recorded'},
            'llm_record':rec,'trace':t}


def test_common_field_removes_prefix_and_private_facts():
    c=case();c['trace']['metadata']['hidden_fact']=True;c['trace']['steps'][1]['observation_complete']=True
    shared=common_trace(c)
    assert len(shared['steps'])==1 and shared['steps'][0]['sent']=='pairing_request_pkt'
    assert shared['steps'][0]['received_details'][0]['fields']['max_key_size']==16
    assert shared['steps'][0]['observation_complete'] is False
    assert 'hidden_fact' not in shared['metadata']


def test_common_field_rejects_conflicting_observations():
    c=case();c['trace']['steps'][1]['received']=['pairing_failed_pkt']
    assert common_trace(c) is None


def test_common_empty_never_claims_complete():
    c=case(empty=True);c['trace']['steps'][1]['observation_complete']=True
    shared=common_trace(c)
    assert shared['steps'][0]['received']==[] and shared['steps'][0]['observation_complete'] is False


def test_common_state_does_not_use_richer_evidence():
    c=case('state');c['trace']['metadata']['hidden_fact']=True
    c['trace']['steps'][1]['observation_complete']=True
    shared=common_trace(c)
    assert len(shared['steps'])==2 and not any(s['observation_complete'] for s in shared['steps'])
    assert 'hidden_fact' not in shared['metadata']
    assert all('received_details' not in s for s in shared['steps'])


def test_unattributed_campaign_cannot_become_common():
    c=case();c['info']['source_kind']='campaign';c['campaign_report']={}
    assert common_trace(c) is None
    assert observed_context(c)['method']=='unknown'


def test_candidate_selection_not_approval():
    c=case();c['llm_record']['mutation']='ll_unknown_rsp_pkt';rules,_,contracts=frozen_rules()
    r=candidates(c,{'sha256':'fixture','status':'available','reference':{}},rules,contracts)
    assert r['candidate_rules']==[] and r['decision']=='pending'
    assert r['observed_context']['method']=='unknown'


@pytest.mark.parametrize('change,want',[(None,'matched'),('mutation','mutation_mismatch'),('response','response_echo_mismatch')])
def test_field_answer_identity(change,want):
    r=case()['llm_record'];p={'Mutation':r['mutation'],'actual_response':r['fuzz_result'],'Judgment':'Correct'}
    if change=='mutation':p['Mutation']='ll_pause_enc_req_pkt,BTLE_DATA,RFU,07'
    if change=='response':p['actual_response']='empty'
    assert output_identity({'status':'parsed','branch':'field','parsed_output':p},r)['status']==want


def test_state_answer_identity_and_prompt_example():
    r=case('state')['llm_record'];p={'Packet':r['mutation'],'Input':r['base_path'],'Output':r['outputs'],'Conclusion':'The device response is correct'}
    assert output_identity({'status':'parsed','branch':'state','parsed_output':p},r)['status']=='matched'
    p['Input']='The input sequence of packets'
    assert output_identity({'status':'parsed','branch':'state','parsed_output':p},r)['status']=='state_sequence_mismatch'
    assert output_identity({'status':'invalid_llm_output'},r)['status']=='not_parsed'


def test_frozen_hash_portable_and_content_sensitive(tmp_path):
    a=tmp_path/'lf';b=tmp_path/'crlf';a.mkdir();b.mkdir()
    for p in (ROOT/'rules/approved').glob('*.json'):
        raw=p.read_bytes().replace(b'\r\n',b'\n');(a/p.name).write_bytes(raw);(b/p.name).write_bytes(raw.replace(b'\n',b'\r\n'))
    x=load_rules(a).ruleset['sha256'];y=load_rules(b).ruleset['sha256']
    assert x==y==frozen_rules()[1]['sha256']
    p=next(b.glob('*.json'));p.write_bytes(p.read_bytes()+b' ')
    assert load_rules(b).ruleset['sha256']!=x


def test_sdk_client_hooks_cached_client_and_budget(monkeypatch):
    # Simulate the actual SDK wrapper method while using real HTTPX transport.
    # A separate CLI self-test exercises the installed real SDK in Ubuntu.
    openai=ModuleType('openai');base=ModuleType('openai._base_client')
    class SDK:
        def __init__(self, client):self._client=client
        def request(self,path):return self._client.post('https://api.openai.com/v1/'+path,json={'secret':'fixture'})
    base.SyncAPIClient=SDK;monkeypatch.setitem(sys.modules,'openai',openai);monkeypatch.setitem(sys.modules,'openai._base_client',base)
    def reply(req):
        e=req.url.path.endswith('embeddings')
        return httpx.Response(200,json={'model':'embed' if e else 'gen','usage':{'prompt_tokens':5 if e else 7,'completion_tokens':0 if e else 2,'total_tokens':5 if e else 9}})
    audit=TransportAudit(2)
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        old=copy.copy(client.event_hooks);sdk=SDK(client)
        with audit.observe():
            sdk.request('chat/completions');sdk.request('embeddings')
            with pytest.raises(UsageBudgetExceeded):sdk.request('embeddings')
        assert client.event_hooks==old
    report=summarize(audit.events,{'gen':{'input':1,'output':2},'embed':{'input':1,'output':0}})
    assert report['observed_requests']==2 and report['reported_total_tokens']==14
    assert report['embedding_requests']==1 and audit.sdk_clients_attached==1 and audit.blocked==1
    assert 'secret' not in json.dumps(audit.events)
    assert reconcile(report,{'successful_requests':1,'total_tokens':9})['accounting_reconciled']


def test_missing_transport_cannot_claim_success_or_zero_cost():
    audit=TransportAudit(2);summary=summarize([])
    assert not reconcile(summary,{'successful_requests':1,'total_tokens':9})['accounting_reconciled']
    assert summary['observed_token_cost_usd'] is None
    audit.check_callback(summary,{'successful_requests':1})
    assert audit.unobserved_callback_detected
    with pytest.raises(UsageBudgetExceeded):audit._request(httpx.Request('POST','https://api.openai.com/v1/embeddings'))



def test_unknown_sdk_client_counts_blocked():
    audit=TransportAudit(2)
    with pytest.raises(UsageBudgetExceeded, match='builtins.object'):
        audit.attach(object())
    assert audit.blocked==1 and not audit.events


def test_optional_native_backend_registered(monkeypatch):
    # The local environment may not install HTTPX2. Exercise registration with
    # a distinct client class; the installed SDK smoke tests the native library.
    import Comparison.pilot_usage as usage
    class NativeClient(httpx.Client):
        pass
    class NativeAsyncClient(httpx.AsyncClient):
        pass
    native=ModuleType('httpx2');native.Client=NativeClient;native.AsyncClient=NativeAsyncClient
    native.ResponseNotRead=httpx.ResponseNotRead
    monkeypatch.setitem(sys.modules,'httpx2',native)
    assert native in usage.http_backends()
    audit=TransportAudit(1)
    with NativeClient(transport=httpx.MockTransport(lambda req: httpx.Response(200,json={
            'model':'fixture','usage':{'prompt_tokens':1,'completion_tokens':2,'total_tokens':3}}))) as client:
        with audit.observe():
            audit.attach(client)
            client.post('https://api.openai.com/v1/chat/completions')
            with pytest.raises(UsageBudgetExceeded):
                client.post('https://api.openai.com/v1/chat/completions')
    assert len(audit.events)==1 and audit.blocked==1
    assert summarize(audit.events)['reported_total_tokens']==3
