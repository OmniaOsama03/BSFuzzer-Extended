"""Known-answer metrics and actual orchestration with synthetic I/O only."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import pytest
from scripts import stage54_platform as p, stage5_generate as gen
from srcs.Generation import candidates as c, execution as e
from srcs.Comparison import campaign_metrics as m
from srcs.Test_Seq_Generation.pairing_coverage_model import CoverageTracker


def config(**changes):
    result={'format':'stage54-config-1','purpose':'development_pilot','seeds':[72311],
            'fields':1,'states':1,'seconds':120,'generation_fields':2,'generation_states':2,
            'validation_api_requests':0}
    result.update(changes);return result


def fixture_module(path,name):
    spec=importlib.util.spec_from_file_location(name,p.ROOT/path)
    mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod)
    return mod


def row(branch,index,seed=72311):
    raw=[c.FIELD_PACKET,c.FIELD_LAYER,'authentication','0D'] if branch=='field' else {'packet_name':c.BASE_PATH[-1],'path':','.join(c.BASE_PATH)}
    return c.candidate('template',seed,branch,index,raw)


@pytest.mark.parametrize('bad',[{'purpose':'heldout'},{'seeds':[72311,72311]},{'seeds':[1]}, {'seeds':[True]},
    {'fields':True},{'fields':3},{'seconds':0},{'seconds':True},{'validation_api_requests':-1},
    {'fields':0,'states':0},{'generation_fields':101},{'unknown':'not_allowed'}])
def test_reject_bad_config(bad):
    with pytest.raises(ValueError):p.checked_config(config(**bad))


def test_matrix_has_twenty_distinct_slots():
    doc=p.matrix(config(seeds=list(p.SEEDS)))
    assert doc['five_seed_design'] and len(doc['runs'])==20 and not doc['final_experiment_authorized']
    assert len({(r['seed'],r['configuration']) for r in doc['runs']})==20
    assert {r['case_budget'] for r in doc['runs']}=={2}
    assert {r['runtime_budget_seconds'] for r in doc['runs']}=={120}


def test_seeded_schedule_keeps_duplicates_and_shortages():
    rows=[row('field',i) for i in range(1,9)]+[row('state',1)]
    selected,alloc=p.seeded_select(rows,'template',72311,4,3)
    assert len(selected)==5 and alloc['state']=={'requested':3,'eligible':1,'scheduled':1,'unfilled':2}
    assert len({r['candidate']['candidate_id'] for r in selected})==5
    assert len({r['execution_actions_sha256'] for r in selected})==2
    assert p.seeded_select(rows,'template',72311,4,3)==(selected,alloc)
    other=[row('field',i,72322) for i in range(1,9)]+[row('state',1,72322)]
    b,_=p.seeded_select(other,'template',72322,4,3)
    assert [r['candidate']['occurrence'] for r in selected]!=[r['candidate']['occurrence'] for r in b]
    with pytest.raises(ValueError):p.seeded_select(rows+[rows[0]],'template',72311,4,3)


def report(mode,states,edges=()):
    t=CoverageTracker(mode)
    for state in states:t.credit(state,source='strict_host_rx',artifact='fixture',observed=True)
    for a,b in edges:t.edge(a,b,source='strict_host_rx',artifact='fixture',observed=True)
    return t.report()


def test_coverage_known_union_no_inferred_edges():
    a=report('sc',['connected','pairing_negotiated'],[('connected','pairing_negotiated')]);b=report('sc',['connected','disconnected'])
    rows=[{'execution_id':k,'started':s,'end_offset_ns':t,'coverage':v} for k,s,t,v in [('a',True,2_000_000_000,a),('b',True,4_000_000_000,b),('c',True,5_000_000_000,None),('d',False,None,None)]]
    x=m.coverage_curve(rows,'sc',elapsed_ns=6_000_000_000)
    assert (x['covered_states'],x['covered_transitions'],x['denominator_states'],x['denominator_transitions'])==(3,1,15,27)
    assert x['state_fraction']==3/15 and x['transition_fraction']==1/27
    assert [v['covered_states'] for v in x['points']]==[2,3,3,3]
    assert [v['covered_transitions'] for v in x['points']]==[1,1,1,1]
    assert x['evidence_available']==2 and x['evidence_rate_started']==2/3 and x['time_curve_complete']
    assert x['points'][-1]['elapsed_seconds'] is None


@pytest.mark.parametrize('change',[{'execution_id':'a'},{'end_offset_ns':0},{'end_offset_ns':10},{'started':False}])
def test_bad_coverage_identity_or_clock(change):
    a={'execution_id':'a','started':True,'end_offset_ns':1,'coverage':report('sc',['connected'])}
    b=dict(a,execution_id='b',end_offset_ns=2);b.update(change)
    with pytest.raises(ValueError):m.coverage_curve([a,b],'sc',elapsed_ns=3)


def test_missing_time_unknown():
    x=m.coverage_curve([{'execution_id':'a','started':True,'end_offset_ns':None,'coverage':report('sc_passkey',['connected'])}],'sc_passkey')
    assert x['covered_states']==1 and not x['time_curve_complete'] and x['points'][0]['elapsed_seconds'] is None
    with pytest.raises(ValueError):m.coverage('sc',{'connected'},[('connected','pairing_negotiated')])
    with pytest.raises(ValueError):m.coverage('sc',{'passkey_20_verified'},[])


def test_rates_known_answers():
    counts={'scheduled':10,'started':7,'completed':4,'not_started':3,'attempted':5,'not_attempted':4,'attempt_unknown':1}
    x=m.execution_rates(counts,elapsed_ns=12_000_000_000,time_budget_seconds=10)
    assert x['completion_rate_scheduled']==.4 and x['completion_rate_started']==4/7
    assert x['completed_per_second']==1/3 and x['attempted_per_second']==5/12
    assert x['time_budget_utilization']==1.2 and x['time_budget_overrun_seconds']==2
    unknown=m.execution_rates(dict(counts,attempted=None),elapsed_ns=None)
    assert unknown['attempt_rate_scheduled'] is None and unknown['completed_per_second'] is None
    with pytest.raises(ValueError):m.execution_rates(dict(counts,attempt_unknown=2))
    with pytest.raises(ValueError):m.execution_rates(dict(counts,completed=8))


def test_seed_stats_known_mean_sd_and_missing():
    x=m.seed_stats({72311:1,72322:3,72333:None},resamples=100)
    assert x['mean']==2 and x['sample_sd']==pytest.approx(2**.5) and x['missing_seeds']==[72333]
    assert x['n_seeds']==2 and x['ci95']==[1,3]
    assert m.seed_stats({72311:1})['ci95'] is None and m.seed_stats({72311:None})['mean'] is None
    assert m.seed_stats({72311:2,72322:2})['ci95']==[2,2]


def test_abstention_accuracy_known_answer():
    from Comparison.metrics import measure
    x=measure([('PASS','PASS'),('PASS','FAIL'),('PASS','INCONCLUSIVE'),('FAIL','FAIL'),('FAIL','PASS'),('FAIL','ERROR')])
    assert x['n']==6 and x['accuracy']==2/6 and x['conditional_accuracy']==.5
    assert x['false_positive']==1 and x['missed_violations']==2
    assert x['precision']==.5 and x['recall']==1/3 and x['f1']==.4 and x['coverage']==4/6
    assert measure([])['accuracy'] is None


def test_fault_curve_known_answer():
    def r(k,f,v='FAIL',eligible=True):return {'case_id':k,'confirmed_fault_id':f,'eligible':eligible,'label':'FAIL','oracle_verdict':v}
    rows=[r('a','x'),r('b','x'),r('c','y','INCONCLUSIVE'),r('d',None),r('e','z',eligible=False)]
    clock={'a':7_000_000_000,'b':2_000_000_000,'c':8_000_000_000,'d':9_000_000_000,'e':10_000_000_000}
    x=m.fault_curve(rows,clock,elapsed_ns=10_000_000_000)
    assert x['confirmed_fault_count']==2 and x['time_to_first_seconds']==2 and x['faults_per_second']==.2
    assert [v['cumulative_timed_faults'] for v in x['points']]==[1,2]
    x=m.fault_curve(rows,clock,validator='oracle',elapsed_ns=10_000_000_000)
    assert x['confirmed_fault_ids']==['x'] and x['faults_per_second']==.1
    clock['b']=None;x=m.fault_curve(rows,clock,elapsed_ns=10_000_000_000)
    assert x['untimed_fault_ids']==['x'] and x['time_to_first_seconds'] is None and x['faults_per_second'] is None
    with pytest.raises(ValueError):m.fault_curve(rows+[rows[0]],clock)
    with pytest.raises(ValueError):m.fault_curve([dict(rows[0],label='PASS')],clock)


@pytest.mark.parametrize('scenario',['complete','reference_failure','worker_failure','deadline'])
def test_real_jw_orchestration_synthetic_io(tmp_path,monkeypatch,scenario):
    f=fixture_module('tests/generation/test_execution.py','stage54_execution_fixture')
    ref=fixture_module('tests/pairing/test_stage3310_justworks_trace.py','stage54_reference_fixture')
    source=tmp_path/'generation';source.mkdir()
    assert gen.main(['--generator','template','--seed','72311','--field-count','2','--state-count','2','--out',str(source/'template')])==0
    cfg=config(seconds=2 if scenario=='deadline' else 120)
    plan_dir=tmp_path/'plan';plan=p.make_jw_plan(cfg,'template',72311,source,plan_dir)
    assert len(plan['schedule'])==2 and p.verify_jw_plan(plan_dir)==plan
    assert p.make_jw_plan(cfg,'template',72311,source,tmp_path/'repeat')['schedule']==plan['schedule']
    serial=tmp_path/'serial.log';serial.write_text('old history\n')
    calls=[];clock=[0]
    def tick():clock[0]+=1_000_000;return clock[0]
    monkeypatch.setattr(p,'time',SimpleNamespace(monotonic_ns=tick,sleep=lambda seconds:None))
    def child(command,log,env,timeout):
        assert 'OPENAI_API_KEY' not in env and env['BSFUZZ_PAIRING_TYPE']=='sc'
        if log.name=='host.log':
            log.write_text(ref.HOST)
            if scenario!='reference_failure':
                with serial.open('a') as stream:stream.write(ref.DEVICE)
            return {'status':'returned','returncode':0}
        item=e.read_json(log.parent/'case.json');calls.append((item['number'],timeout));log.write_text('synthetic only\n')
        process,_=f.execute_fixture(log.parent,item['candidate'],fail_at=1 if scenario=='worker_failure' else None)
        with serial.open('a') as stream:stream.write(f'I (11) SEC_GATTS_DEMO: Connected, conn_id 0, remote {f.CENTRAL}\n')
        if scenario=='deadline':clock[0]+=3_000_000_000
        return process
    monkeypatch.setattr(p.jw,'subprocess_case',child);monkeypatch.setattr(p.jw,'SERIAL_TAIL_SECONDS',0)
    for name in c.STATE_PACKETS:
        short=name.removeprefix('smp_')
        if short not in f.PACKETS:f.PACKETS[short]=f.ll(100+len(f.PACKETS))
    monkeypatch.setattr(f,'packet_name',lambda data:next((name for name,packet in f.PACKETS.items() if f.frame(packet)['kind']==f.frame(data)['kind'] and f.frame(packet)['code']==f.frame(data)['code']),None))
    out=tmp_path/'run';summary=p.run_jw(plan_dir,out,serial,'/dev/null',True,True)
    expected={'complete':(2,2),'reference_failure':(0,0),'worker_failure':(1,0),'deadline':(1,1)}[scenario]
    assert (summary['total']['started'],summary['total']['completed'])==expected
    assert summary['total']['scheduled']==2 and summary['total']['not_started']==2-expected[0]
    assert len(calls)==expected[0] and p.review_jw(out)==summary
    assert (summary['rates']['time_budget_overrun_seconds']>0)==(scenario=='deadline')
    collection=tmp_path/'collection';r=p.collect([out],[],collection,cfg)
    assert r['mapped_case_count']==expected[1] and not r['comparison_authorized']
    assert p.verify_collection(collection)[0]==r
    if scenario=='complete':
        _,cases,mapping=p.paired_inventory(collection);assert len(cases)==len(mapping)==2
        assert p.main(['prepare','--collection',str(collection),'--out',str(tmp_path/'scope')])==0
        assert r['runs'][0]['coverage']['covered_states']==1 and r['runs'][0]['coverage']['covered_transitions']==0
        # Explicit synthetic fixture scope and labels, not actual DUT truth.
        from Comparison.demo import FIELD,STATE,_mock_llm
        from Comparison.runner import execute,prepare_labels
        scopes=e.read_rows(tmp_path/'scope'/'scope_template.jsonl')
        for scope in scopes:
            scope.update(decision='exclude',reviewer='SYNTHETIC TEST ONLY',rationale='No real labels in this simulated run')
        scope_path=tmp_path/'scopes.jsonl';e.write_rows(scope_path,scopes)
        labels=tmp_path/'labels.jsonl';prepare_labels(collection/'sources.json',FIELD,STATE,scope_path,labels)
        validation=tmp_path/'validation';execute(collection/'sources.json',FIELD,STATE,validation,scopes_path=scope_path,mode='mock',evaluator=_mock_llm)
        scored,extra=p.score_collection(collection,validation,labels,tmp_path/'score')
        assert scored['groups']['pooled_all']['labeled_binary_cases']==0
        assert extra['fault_curves'][0]['unresolved_or_excluded']==2
        assert extra['metrics_by_generator_configuration']['template_justworks']['labeled_binary_cases']==0
        if importlib.util.find_spec('matplotlib') is not None:
            plots=p.figures(collection,tmp_path/'figures',tmp_path/'score')
            assert (plots/'state_scheduled_index.png').is_file()
            assert not (plots/'validator_accuracy.png').exists()
    with pytest.raises(FileExistsError):p.collect([out],[],collection,cfg)
    path=out/'outcomes.jsonl';path.write_bytes(path.read_bytes()+b'{}\n')
    with pytest.raises(ValueError):p.verify_collection(collection)


def test_generation_metrics(tmp_path,monkeypatch):
    f=fixture_module('tests/generation/test_execution.py','stage54_generation_fixture')
    d=p.generation_metrics(f.synthetic_direct_generation(tmp_path,monkeypatch),'direct_llm')
    assert d['proposed']==4 and d['unique_normalized_eligible']==2 and d['generation_api_requests']==2
    assert d['generation_input_tokens']==22 and d['generation_output_tokens']==14
    orig=tmp_path/'original';assert gen.main(['--generator','bsfuzzer','--seed','72311','--out',str(orig)])==0
    x=p.generation_metrics(orig,'bsfuzzer')
    assert x['proposed']==3873 and x['eligible']==172 and x['generation_elapsed_seconds'] is None
    assert x['generation_api_requests'] is None and x['generation_cost_usd_estimate'] is None


def test_real_passkey_plan(tmp_path):
    from scripts.plan_stage33_mutations import run
    original=tmp_path/'original';run(out=original,xml_override=gen.XML)
    plan=tmp_path/'pk';schedule=p.plan_passkey(config(),72311,original,plan)
    doc,checked,batches=p.verify_passkey_plan(plan)
    assert schedule==checked and len(checked['selected_cases'])==2 and len(batches)==1
    assert sum(doc['branch_allocation'].values())==2 and not doc['final_experiment_authorized']
    assert p.plan_passkey(config(),72311,original,tmp_path/'pk2')['selected_cases']==schedule['selected_cases']
    batches[0].write_bytes(batches[0].read_bytes()+b' ')
    with pytest.raises(ValueError):p.verify_passkey_plan(plan)


def test_live_ack_before_output(tmp_path):
    with pytest.raises(ValueError):p.run_jw(tmp_path/'missing',tmp_path/'out',tmp_path/'serial','/dev/null',False,True)
    with pytest.raises(ValueError):p.run_passkey(tmp_path/'missing',tmp_path/'serial',True,False)
    assert not (tmp_path/'out').exists()


def test_synthetic_demo_cli(tmp_path):
    assert p.main(['demo','--out',str(tmp_path/'demo')])==0
    result=e.read_json(tmp_path/'demo'/'scores'/'metrics.json')
    assert result['groups']['pooled_all']['labeled_binary_cases']==38
    assert result['partition']=='development'
