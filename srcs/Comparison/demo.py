"""End-to-end synthetic demo. Not real Bluetooth ground truth or LLM performance."""
from pathlib import Path
from .inputs import ROOT,write_rows,write_json,read_rows
from .runner import prepare,prepare_labels,execute,make_output
from .metrics import score
from Oracle.adapters.semfuzz import normalize_semfuzz_record

SEEDS=(72311,72322,72333,72344,72355)
FIELD=ROOT/'result/log_file/Esp32/answer_result1_converted.json'
STATE=ROOT/'result/log_file/Esp32/answer_result2.json'


def _fixture(method,branch,number,value):
    response='(pairing_response_pkt)' if value is not None else '(empty)'
    record={'base_path':'(pairing_request_pkt)','outputs':response,
            'mutation':'pairing_request_pkt,SM_Pairing_Request,max_key_size,10' if branch=='field' else 'pairing_request_pkt',
            'fuzz_result':None,'pairing_type':method}
    if branch=='field':
        record['fuzz_result']='empty' if value is None else (f'Total response packets number: 1\n\nThe 1 packet name: SM_Pairing_Response\n  max_key_size: 0x{value:02x}')
    trace=normalize_semfuzz_record(record,'synthetic-demo',number)
    trace['source']['kind']='synthetic'
    if branch=='state' and value is not None:
        # Richer synthetic evidence is not visible in the original state prompt.
        trace['steps'][0]['received_details']=[{'packet':'pairing_response_pkt','fields':{'max_key_size':value},'source':'fuzz_result'}]
    return {'trace':trace,'llm_record':record}


def _mock_llm(record,number,**kwargs):
    # Fixed, intentionally imperfect replies. Never read any label or call a model.
    if record['fuzz_result'] is None:
        text='The device response is incorrect.' if number%2==0 else 'Response appears uncertain; cannot determine compliance.'
    else:
        text='Correct'
    return {'status':'parsed','raw_judgment':text,'raw_output':text,'usage':None,
            'usage_provenance':'synthetic_mock_no_api_request','model':'MOCK_ONLY'}


def demo(out):
    out=Path(out).resolve();make_output(out)
    sources=[];expected={}
    for seed_index,seed in enumerate(SEEDS):
        for config in ('just_works','passkey_entry','mixed'):
            methods=('just_works','passkey_entry') if config=='mixed' else (config,)
            run_id=f'synthetic-{config}-{seed}'
            rows=[]
            for method in methods:
                for branch in ('field','state'):
                    value=16 if (seed_index+(branch=='state')+(method=='passkey_entry'))%2==0 else 6
                    # Include an independently unresolved synthetic observation.
                    if seed_index==4 and branch=='state' and method=='passkey_entry': value=None
                    number=len(rows)+1
                    rows.append(_fixture(method,branch,number,value))
                    expected[f'{run_id}:{number}']='UNRESOLVED' if value is None else 'PASS' if value==16 else 'FAIL'
            path=out/(run_id+'.jsonl');write_rows(path,rows)
            sources.append({'kind':'offline','path':str(path),'pairing':'per_record' if config=='mixed' else config,
                            'configuration':config,'seed':seed,'run_id':run_id,'partition':'development'})
    conf=out/'sources.json';write_json(conf,{'format':'paired-sources-1','sources':sources})
    inv=out/'inventory';prepare(conf,FIELD,STATE,inv)
    scopes=[r for _,r in read_rows(inv/'scope_template.jsonl')]
    infos={r['case_id']:r for _,r in read_rows(inv/'inventory.jsonl')}
    for s in scopes:
        s.update(decision='include',objective_id='synthetic-fixture-response-size',objective='SYNTHETIC R001 test only',
                 rule_ids=['RULE-R1-001'],evidence_class='common_reviewed' if infos[s['case_id']]['branch']=='field' else 'asymmetric',
                 reviewer='SYNTHETIC DEMO ONLY',rationale='Tests software mechanics, not a claim of real BLE objective equivalence')
    scopes_path=out/'scopes.jsonl';write_rows(scopes_path,scopes)
    blank=out/'blank_labels.jsonl';prepare_labels(conf,FIELD,STATE,scopes_path,blank)
    labels=[r for _,r in read_rows(blank)]
    for label in labels:
        value=expected[label['case_id']]
        label.update(label=value,reviewer='SYNTHETIC DEMO ONLY',spec_reference='fabricated fixture; no hardware or human verification',
                     rationale='known fixture value only',tester_input_validity='unknown')
    truth=out/'synthetic_labels.jsonl';write_rows(truth,labels)
    run=out/'run';execute(conf,FIELD,STATE,run,scopes_path=scopes_path,mode='mock',evaluator=_mock_llm)
    result=score(run,truth,out/'scores')
    return {'mode':'synthetic_mock_only','cases':len(labels),'binary_labels':result['groups']['pooled_all']['labeled_binary_cases'],
            'five_fixed_seeds_per_configuration':result['matches_stage3312_fixed_seeds'],
            'configurations':list(result['seed_ids_with_binary_labels']),
            'llm_api_calls':0,'real_accuracy_claim':False,'results':str(out/'scores'/'metrics.json')}
