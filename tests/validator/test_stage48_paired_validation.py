"""Paired pipeline tests. All labels and agent responses are synthetic, no hardware/API."""
import copy
import json
from pathlib import Path
import pytest

from Comparison.inputs import (ROOT,digest,read_rows,write_rows,write_json,load_json,load_cases,frozen_rules)
from Comparison.runner import (prepare,prepare_labels,execute,map_llm,aggregate_oracle,reference,
                              load_scopes,unproven_absence,development_gate)
from Comparison.metrics import measure,score,seed_uncertainty,paired_difference,measured_cost
from Oracle.adapters.semfuzz import normalize_semfuzz_record
from BSFuzz.srcs.Bug_Verification import Validation

FIELD=ROOT/'result/log_file/Esp32/answer_result1_converted.json'
STATE=ROOT/'result/log_file/Esp32/answer_result2.json'
RID='RULE-R1-001'


def native(value=16,branch='field',empty=False):
    return {'base_path':'(pairing_request_pkt)','outputs':'(empty)' if empty else '(pairing_response_pkt)',
            'mutation':'pairing_request_pkt,SM_Pairing_Request,max_key_size,10' if branch=='field' else 'pairing_request_pkt',
            'fuzz_result':('empty' if empty else f'Total response packets number: 1\n\nThe 1 packet name: SM_Pairing_Response\n  max_key_size: 0x{value:02x}') if branch=='field' else None}


def source_config(tmp_path,definitions=None,partition='development'):
    definitions=definitions or [('just_works','just_works',72311,'field',16),('just_works','just_works',72322,'state',6),
        ('passkey_entry','passkey_entry',72311,'field',16),('passkey_entry','mixed',72322,'state',6),
        ('just_works','mixed',72311,'field',16)]
    sources=[]
    for i,(method,config,seed,branch,value) in enumerate(definitions):
        rec=native(value,branch,empty=value is None)
        trace=normalize_semfuzz_record(rec,'synthetic',i+1)
        trace['source']['kind']='synthetic'; trace['metadata']['pairing_type']=method
        if branch=='state' and value is not None:
            trace['steps'][0]['received_details']=[{'packet':'pairing_response_pkt','fields':{'max_key_size':value},'source':'fuzz_result'}]
        path=tmp_path/f'source{i}.jsonl';write_rows(path,[{'trace':trace,'llm_record':rec}])
        sources.append({'kind':'offline','path':str(path),'pairing':method,'configuration':config,'seed':seed,'run_id':f'r{i}','partition':partition})
    cfg=tmp_path/'sources.json';write_json(cfg,{'format':'paired-sources-1','sources':sources});return cfg


def reviewed_scopes(tmp_path,cfg):
    inventory=tmp_path/'inventory';prepare(cfg,FIELD,STATE,inventory)
    rows=[r for _,r in read_rows(inventory/'scope_template.jsonl')]
    # Synthetic alignment is deliberately a fixture, NOT a real approval of
    # these field/state objective equivalences.
    for s in rows:
        s.update(decision='include',objective_id='synthetic-response-test',objective='SYNTHETIC scoped response test',
                 rule_ids=[RID],evidence_class='common_reviewed',reviewer='synthetic-fixture',rationale='testing mechanics only')
    out=tmp_path/'scopes.jsonl';write_rows(out,rows);return out


@pytest.mark.parametrize('text,want',[('Correct','PASS'),('Incorrect','FAIL'),('The device response is incorrect.','FAIL'),
    ('the response is correct','PASS'),('invalid input','INCONCLUSIVE'),('state invalid','INCONCLUSIVE'),
    ('not incorrect','INCONCLUSIVE'),('Correct but the response was non-compliant','INCONCLUSIVE'),
    ('incorrect input; compliant response','INCONCLUSIVE'),(None,'INCONCLUSIVE'),(True,'INCONCLUSIVE')])
def test_mapping(text,want):
    assert map_llm({'status':'parsed','raw_judgment':text})[0]==want


@pytest.mark.parametrize('status,want',[('error','ERROR'),('invalid_llm_output','INCONCLUSIVE'),('missing_reference_rule','INCONCLUSIVE'),('unclassified_record','INCONCLUSIVE')])
def test_non_verdicts(status,want):
    assert map_llm({'status':status,'raw_judgment':'Correct'})[0]==want


def test_metric_denominator():
    pairs=[('FAIL','FAIL'),('FAIL','PASS'),('FAIL','INCONCLUSIVE'),('FAIL','ERROR'),('FAIL','NOT_APPLICABLE'),
           ('PASS','PASS'),('PASS','FAIL'),('PASS','INCONCLUSIVE')]
    m=measure(pairs)
    assert m['n']==8 and m['accuracy']==.25 and m['coverage']==.5 and m['conditional_accuracy']==.5
    assert m['false_positive']==1 and m['missed_violations']==4 and m['explicit_false_negative']==1
    assert m['precision']==.5 and m['recall']==.2 and m['f1']==pytest.approx(2/7)
    assert measure([])['accuracy'] is None and measure([('PASS','PASS')])['precision'] is None


def test_target_aggregation_never_credits_unrelated_or_prefix():
    s={'decision':'include','rule_ids':['target']}
    r={'rule_results':[{'rule_id':'target','verdict':'INCONCLUSIVE'},{'rule_id':'unrelated','verdict':'FAIL'}],
       'reference_prefix_rule_results':[{'rule_id':'target','verdict':'PASS'}]}
    assert aggregate_oracle(r,s)[0]=='INCONCLUSIVE'
    r['rule_results'][0]['verdict']='PASS'; assert aggregate_oracle(r,s)[0]=='PASS'
    s['rule_ids'].append('missing'); assert aggregate_oracle(r,s)[0]=='INCONCLUSIVE'
    r['rule_results'][0]['verdict']='FAIL'; assert aggregate_oracle(r,s)[0]=='FAIL'
    assert aggregate_oracle({'rule_results':[],'errors':['invalid trace']},s)[0]=='ERROR'


def test_seed_clusters_pool_counts_not_seed_means():
    rows=[{'seed':1,'label':'PASS','oracle_verdict':'PASS','llm_verdict':'FAIL','llm_guarded_verdict':'FAIL'}]*9
    rows += [{'seed':2,'label':'FAIL','oracle_verdict':'PASS','llm_verdict':'FAIL','llm_guarded_verdict':'FAIL'}]
    assert paired_difference(rows)['accuracy_difference']==.8
    a=seed_uncertainty(rows,'oracle',repetitions=100)
    assert a==seed_uncertainty(rows,'oracle',repetitions=100) and a['seed_count']==2
    assert seed_uncertainty(rows[:9],'oracle')['accuracy_ci95'] is None


class MockAgent:
    def __init__(self,branch,seen):self.branch=branch;self.seen=seen
    def invoke(self,data):
        self.seen.append((self.branch,data['input']))
        key='Judgment' if self.branch=='field' else 'Conclusion'
        answer='Correct' if self.branch=='field' else 'The device response is incorrect.'
        return {'output':'Final Answer: '+json.dumps({key:answer})}


def test_complete_paired_path_with_original_validator_mocked_agent(tmp_path,monkeypatch):
    cfg=source_config(tmp_path); scopes=reviewed_scopes(tmp_path,cfg)
    labels=tmp_path/'labels.jsonl';prepare_labels(cfg,FIELD,STATE,scopes,labels)
    truth=[r for _,r in read_rows(labels)]
    for i,r in enumerate(truth):
        r.update(label='FAIL' if i in (1,3) else 'PASS',reviewer='synthetic independent fixture',
                 spec_reference='synthetic test reference',rationale='fixture only',tester_input_validity='invalid' if i==3 else 'valid',
                 confirmed_fault_id='synthetic-duplicate-fault' if i in (1,3) else None)
    labels.unlink();write_rows(labels,truth)
    seen=[]
    monkeypatch.setattr(Validation,'get_model',lambda name:name)
    monkeypatch.setattr(Validation,'create_agent',lambda model,**kw:MockAgent(model,seen))
    monkeypatch.setattr(Validation,'build_field_prompt',lambda **kw:json.dumps(kw))
    monkeypatch.setattr(Validation,'build_state_prompt',lambda **kw:json.dumps(kw))
    out=tmp_path/'run'
    predictions=execute(cfg,FIELD,STATE,out,scopes_path=scopes,mode='mock',evaluator=Validation.evaluate_one)
    assert len(seen)==len(predictions)==5
    assert all('synthetic-duplicate-fault' not in data for _,data in seen)
    assert [r['oracle']['verdict'] for r in predictions]==['PASS','FAIL','PASS','FAIL','PASS']
    assert all(r['llm']['raw']['status']=='parsed' for r in predictions)
    assert load_json(out/'run_manifest.json')['ground_truth_read'] is False
    result=score(out,labels,tmp_path/'scores')
    pool=result['groups']['pooled_all']['all_eligible_labeled']['metrics']
    assert pool['oracle']['accuracy']==pool['llm']['accuracy']==1 and pool['oracle']['n']==5
    assert result['groups']['configuration:mixed']['labeled_binary_cases']==2
    assert result['groups']['pairing:just_works']['labeled_binary_cases']==3
    assert result['groups']['pairing:passkey_entry/branch:state']['labeled_binary_cases']==1
    assert result['groups']['pooled_all']['faults']['confirmed_fault_count']==1
    assert result['groups']['pooled_all']['faults']['by_validator']['oracle']['detected_confirmed_fault_count']==1
    assert result['groups']['pooled_all']['efficiency']['total_llm_api_cost_usd'] is None
    assert (tmp_path/'scores'/'metrics.csv').is_file()


def test_missing_and_incomplete_evidence_are_not_dropped(tmp_path):
    cfg=source_config(tmp_path,[('just_works','just_works',72311,'field',None)])
    scopes=reviewed_scopes(tmp_path,cfg)
    cases=load_cases(cfg);assert unproven_absence(cases[0])
    p=execute(cfg,FIELD,STATE,tmp_path/'run',scopes_path=scopes,mode='mock',
              evaluator=lambda *a,**kw:{'status':'parsed','raw_judgment':'Correct'})[0]
    assert p['oracle']['verdict']=='INCONCLUSIVE'
    assert p['llm']['verdict']=='PASS' and p['llm']['guarded_verdict']=='INCONCLUSIVE'
    assert p['llm']['usage']['successful_requests'] is None


def test_invalid_ground_truth_hash_and_duplicate_are_refused(tmp_path):
    cfg=source_config(tmp_path);scopes=reviewed_scopes(tmp_path,cfg)
    out=tmp_path/'run';execute(cfg,FIELD,STATE,out,scopes_path=scopes,mode='mock',evaluator=lambda *a,**kw:{'status':'error'})
    labels=[r for _,r in read_rows(out/'label_template.jsonl')]
    bad=copy.deepcopy(labels);bad[0]['trace_sha256']='0'*64
    path=tmp_path/'bad';write_rows(path,bad)
    with pytest.raises(ValueError,match='hash mismatch'):score(out,path,tmp_path/'scores')
    path=tmp_path/'dupe';write_rows(path,labels+[labels[0]])
    with pytest.raises(ValueError,match='duplicate'):score(out,path,tmp_path/'scores')
    path=tmp_path/'missing';write_rows(path,labels[:-1])
    with pytest.raises(ValueError,match='every case'):score(out,path,tmp_path/'scores')


def test_scope_tampering_and_live_budget_gate(tmp_path):
    cfg=source_config(tmp_path);scopes=reviewed_scopes(tmp_path,cfg)
    rows=[r for _,r in read_rows(scopes)];rows[0]['label']='PASS'
    bad=tmp_path/'bad';write_rows(bad,rows)
    with pytest.raises(ValueError,match='labels must be separate'):execute(cfg,FIELD,STATE,tmp_path/'out',scopes_path=bad)
    with pytest.raises(ValueError,match='max-cases'):execute(cfg,FIELD,STATE,tmp_path/'out',scopes_path=scopes,mode='live',limit=1)
    assert not (tmp_path/'out').exists()


def test_frozen_approved_collection_and_mock_gate(tmp_path):
    rules,ruleset,contracts=frozen_rules();assert len(rules)==100 and len(contracts)==28
    cfg=source_config(tmp_path,partition='heldout')
    with pytest.raises(ValueError,match='synthetic cases cannot'):load_cases(cfg)


def test_oracle_only_diagnostics_no_model_calls(tmp_path,monkeypatch):
    cfg=source_config(tmp_path)
    monkeypatch.setattr(Validation,'evaluate_one',lambda *a,**kw:pytest.fail('unexpected original validator call'))
    out=tmp_path/'run';execute(cfg,FIELD,STATE,out)
    cov=load_json(out/'coverage.json')
    assert cov['pooled_all']['cases']==5 and cov['pooled_all']['cases_with_any_definitive_rule_not_necessarily_target']==5
    assert cov['pooled_all']['target_verdicts']=={'INCONCLUSIVE':5}
    with pytest.raises(ValueError,match='requires paired execution'):score(out,out/'label_template.jsonl',tmp_path/'score')


def test_real_recorded_inputs_and_development_overlap_gate(tmp_path):
    rows=[native(16),native(6,'state')]
    path=tmp_path/'raw.jsonl';write_rows(path,rows)
    config={'format':'paired-sources-1','sources':[{'kind':'semfuzz','path':str(path),'pairing':'just_works','configuration':'just_works','seed':72311,'run_id':'jw','partition':'development'}]}
    cfg=tmp_path/'cfg.json';write_json(cfg,config)
    inv=tmp_path/'inventory';prepare(cfg,FIELD,STATE,inv)
    assert len(load_cases(cfg))==2
    config['sources'][0]['partition']='heldout';cfg2=tmp_path/'cfg2.json';write_json(cfg2,config)
    heldout=load_cases(cfg2)
    with pytest.raises(ValueError,match='prior development'):development_gate(heldout,[])
    with pytest.raises(ValueError,match='overlaps'):development_gate(heldout,[inv/'inventory.jsonl'])


def test_blinded_mapping_hash_bound_and_no_ground_truth_in_prompt(tmp_path):
    cfg=source_config(tmp_path,[('passkey_entry','passkey_entry',72311,'state',6)])
    scopes=reviewed_scopes(tmp_path,cfg);out=tmp_path/'run'
    execute(cfg,FIELD,STATE,out,scopes_path=scopes,mode='mock',evaluator=lambda *a,**kw:{'status':'parsed','raw_judgment':'The device violated the required behavior because ...','raw_output':'raw'})
    m=[r for _,r in read_rows(out/'llm_mapping_template.jsonl')];assert len(m)==1
    m[0].update(verdict='FAIL',reviewer='synthetic blind reviewer',rationale='response noncompliance')
    mp=tmp_path/'mapping';write_rows(mp,m)
    labels=[r for _,r in read_rows(out/'label_template.jsonl')];labels[0].update(label='FAIL',reviewer='synthetic reviewer',spec_reference='synthetic',rationale='fixture')
    lp=tmp_path/'truth';write_rows(lp,labels)
    result=score(out,lp,tmp_path/'score',mappings_path=mp)
    assert result['groups']['pooled_all']['all_eligible_labeled']['metrics']['llm']['accuracy']==1
    m[0]['raw_sha256']='f'*64;bad=tmp_path/'bad';write_rows(bad,m)
    with pytest.raises(ValueError,match='raw output mismatch'):score(out,lp,tmp_path/'score2',mappings_path=bad)


def test_cost_never_imputes_missing_as_zero():
    table={'models':{'test':{'input_usd_per_million':2,'output_usd_per_million':4}}}
    row={'mode':'live','llm':{'uniform_generation_model_for_cost_estimate':True,'raw':{'model':'test'},'usage':{'prompt_tokens':1000,'completion_tokens':500}}}
    assert measured_cost(row,table)==.004
    row['llm']['usage']['prompt_tokens']=None;assert measured_cost(row,table) is None
    row['mode']='mock';assert measured_cost(row,table) is None


def test_mixed_single_source_requires_explicit_pairing_labels(tmp_path):
    records=[dict(native(16),pairing_type='just_works'),dict(native(6,'state'),pairing_type='sc_passkey')]
    path=tmp_path/'mixed.jsonl';write_rows(path,records)
    config={'format':'paired-sources-1','sources':[{'kind':'semfuzz','path':str(path),'pairing':'per_record','configuration':'mixed',
        'seed':72311,'run_id':'mixed','partition':'development'}]}
    cfg=tmp_path/'cfg.json';write_json(cfg,config)
    cases=load_cases(cfg)
    assert [c['info']['pairing'] for c in cases]==['just_works','passkey_entry']
    assert all(c['info']['configuration']=='mixed' for c in cases)
    records[1].pop('pairing_type');path.unlink();write_rows(path,records)
    with pytest.raises(ValueError,match='explicit per-record'):load_cases(cfg)


def test_contradictory_offline_field_views_rejected(tmp_path):
    cfg=source_config(tmp_path,[('just_works','just_works',72311,'field',16)])
    path=tmp_path/'source0.jsonl';row=read_rows(path)[0][1]
    row['trace']['steps'][0]['received_details'][0]['fields']['max_key_size']=6
    path.unlink();write_rows(path,[row])
    with pytest.raises(ValueError,match='observed fields contradict'):load_cases(cfg)


def test_original_validator_hash_stable_and_prediction_integrity(tmp_path):
    from Comparison.inputs import file_hash
    targets=[ROOT/'srcs/Bug_Verification/Validation.py',ROOT/'srcs/prompt/SemFieldRspValidation.py',ROOT/'srcs/prompt/SemStateRspValidation.py']
    before={p:file_hash(p) for p in targets}
    cfg=source_config(tmp_path,[('just_works','just_works',72311,'field',16)])
    scopes=reviewed_scopes(tmp_path,cfg);out=tmp_path/'run'
    execute(cfg,FIELD,STATE,out,scopes_path=scopes,mode='mock',evaluator=lambda *a,**kw:{'status':'parsed','raw_judgment':'Correct'})
    assert before=={p:file_hash(p) for p in targets}
    with (out/'predictions.jsonl').open('a') as f:f.write('\n')
    with pytest.raises(ValueError,match='prediction file hash mismatch'):score(out,out/'label_template.jsonl',tmp_path/'score')


def test_state_generic_judgment_is_ambiguous():
    assert map_llm({'status':'parsed','raw_judgment':'Incorrect'},'state')[0]=='INCONCLUSIVE'
    assert map_llm({'status':'parsed','raw_judgment':'The device response is incorrect.'},'state')[0]=='FAIL'


def test_live_entrypoint_with_nonoverlapping_heldout_inputs_and_mocked_original(tmp_path,monkeypatch):
    # These are test fixtures of the recorded-file format, not real held-out data.
    def recorded(name,partition,value):
        path=tmp_path/(name+'.jsonl');write_rows(path,[native(value)])
        cfg=tmp_path/(name+'.json');write_json(cfg,{'format':'paired-sources-1','sources':[{'kind':'semfuzz','path':str(path),
            'pairing':'just_works','configuration':'just_works','seed':72311,'run_id':name,'partition':partition}]})
        return cfg
    dev=recorded('dev','development',16);prepare(dev,FIELD,STATE,tmp_path/'dev_inv')
    held=recorded('held','heldout',6);scopes=reviewed_scopes(tmp_path,held)
    seen=[]
    def fake(record,number,**kwargs):
        seen.append(record);return {'status':'parsed','raw_judgment':'Incorrect','raw_output':'fixture',
            'parsed_output':{'Mutation':record['mutation'],'actual_response':record['fuzz_result'],'Judgment':'Incorrect'}}
    monkeypatch.setattr(Validation,'evaluate_one',fake)
    rows=execute(held,FIELD,STATE,tmp_path/'run',scopes_path=scopes,mode='live',limit=1,
                 development_inventories=[tmp_path/'dev_inv'/'inventory.jsonl'])
    assert len(seen)==1 and rows[0]['oracle']['verdict']=='FAIL' and rows[0]['llm']['verdict']=='FAIL'
    assert rows[0]['oracle']['primary_evidence_view']=='common_prompt'
    assert rows[0]['llm']['output_identity']['status']=='matched'
    manifest=load_json(tmp_path/'run'/'run_manifest.json')
    assert manifest['partition']=='heldout' and manifest['ground_truth_read'] is False and len(manifest['development_inventory_hashes'])==1
