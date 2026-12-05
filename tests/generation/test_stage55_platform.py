"""Known-answer checks and simulated I/O; no BLE or paid API."""
from pathlib import Path
import sys
import time
import pytest
from scripts import stage55_platform as s, stage54_platform as p
from srcs.Generation import candidates as c, execution as e


def config(**kw):
    return dict(format='stage54-config-1',purpose='development_pilot',seeds=[72311],fields=1,states=1,seconds=120,generation_fields=2,generation_states=2,validation_api_requests=5) | kw


def setup():
    return dict(hardware='owned lab fixture',jw_firmware='jw',passkey_firmware='pk',reset_bond_policy='same documented reset policy',reviewer='independent reviewer')


@pytest.fixture
def design(tmp_path):
    root=s.init(tmp_path/'design',config(),'development',3,[],setup())
    return s.design(root)


def test_design_frozen_and_reopened(design):
    root,d=design
    assert d['partition']=='development' and not d['rq2_comparability_authorized']
    assert len(e.read_json(root/'matrix.json')['runs'])==4
    assert len(d['code_sha256'])>100
    assert s.design(root)==(root,d)
    with pytest.raises(FileExistsError):s.init(root,config(),'development',3,[],setup())


def test_design_tamper(design):
    root,d=design
    (root/'config.json').write_text('{}')
    with pytest.raises(ValueError):s.design(root)


def test_heldout_requires_five_seeds_and_prior_inventory(tmp_path):
    with pytest.raises(ValueError,match='five fixed'):s.design_document(config(),'heldout',10,[],setup())
    with pytest.raises(ValueError,match='prior development'):s.design_document(config(seeds=list(p.SEEDS)),'heldout',10,[],setup())
    inventory=tmp_path/'inventory.jsonl';e.write_rows(inventory,[dict(partition='development',raw_identity_sha256='a'*64,source_path='/old',source_number=1)])
    hw=setup()|dict(jw_firmware='a'*64,passkey_firmware='b'*64)
    doc=s.design_document(config(seeds=list(p.SEEDS)),'heldout',10,[inventory],hw)
    assert doc['partition']=='heldout' and not doc['rq2_comparability_authorized']
    with pytest.raises(ValueError,match='allowance'):s.design_document(config(seeds=list(p.SEEDS)),'heldout',9,[inventory],hw)


def test_global_budget_no_replenishment(design):
    root,d=design
    with s.exclusive(root):s.reserve(root,d,'generation','first',2);s.reserve(root,d,'validation','first-validation',3)
    root,d=s.design(root)
    assert s.budget_status(root,d)=={'generation':{'limit':3,'reserved':2,'remaining':1},'validation':{'limit':5,'reserved':3,'remaining':2}}
    with pytest.raises(ValueError,match='exhausted'):s.reserve(root,d,'generation','other',2)
    with pytest.raises(FileExistsError):s.reserve(root,d,'generation','first',1)
    s.reserve(root,d,'validation','second-validation',2)
    with pytest.raises(ValueError,match='exhausted'):s.reserve(root,d,'validation','third-validation',1)


def test_lock(design):
    root,_=design
    with s.exclusive(root):
        with pytest.raises(ValueError,match='another'):
            with s.exclusive(root):pass


def test_balanced_native_selection_and_deficit():
    fields=[{'kind':'field','occurrence':i} for i in range(10)]
    states=[{'kind':'original_state_early','occurrence':i} for i in range(2)]
    rows,allocation=s.select_passkey(fields,states,72311,3,4)
    assert len(rows)==5 and allocation['state']==dict(requested=4,eligible=2,scheduled=2,unfilled=2)
    assert sum(x['kind']=='field' for x in rows)==3
    assert s.select_passkey(fields,states,72311,3,4)==(rows,allocation)
    assert len({c.digest(x) for x in rows})==5
    with pytest.raises(ValueError):s.select_passkey(fields+[fields[0]],states,72311,3,4)


ADDR='aa:bb:cc:dd:ee:ff'
CONN=f'SEC_GATTS_DEMO: Connected, conn_id 0, remote {ADDR}\n'
AUTH=f'SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr {ADDR}\n'
DISC=f'SEC_GATTS_DEMO: Disconnected, remote {ADDR}, reason 0x13\n'


@pytest.mark.parametrize('mode,auth',[('sc','ESP_LE_AUTH_REQ_SC_BOND'),('sc_passkey','ESP_LE_AUTH_REQ_SC_MITM_BOND')])
def test_common_device_known_answer(tmp_path,mode,auth):
    f=tmp_path/'device.log';f.write_text(CONN+AUTH+f'SEC_GATTS_DEMO: Pairing successfully, auth_mode {auth}\n'+DISC)
    result=s.common_device(f,ADDR,mode)
    assert set(result['state_ids'])=={'connected','disconnected','device_auth_success'}
    assert result['state_fraction']==3/15 and result['transition_ids']==[]
    assert result['device_result']=='SUCCESS'


@pytest.mark.parametrize('lines',[CONN+CONN,CONN+'SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND\n',CONN+AUTH+'SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_MITM_BOND\n',CONN+AUTH.replace(ADDR,'11:22:33:44:55:66'),CONN+'SEC_GATTS_DEMO: Passkey notify\n'])
def test_common_reject_ambiguous(tmp_path,lines):
    f=tmp_path/'device.log';f.write_text(lines)
    with pytest.raises(ValueError):s.common_device(f,ADDR,'sc')


def test_later_callback_not_credited(tmp_path):
    f=tmp_path/'device.log';f.write_text(CONN+DISC+AUTH+'SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_BOND\n')
    assert set(s.common_device(f,ADDR,'sc')['state_ids'])=={'connected','disconnected'}


def test_actual_native_inventory_plan(tmp_path):
    import subprocess
    original=tmp_path/'original'
    subprocess.run([sys.executable,'-m','scripts.plan_stage33_mutations','--xml',str(s.gen.XML),'--out',str(original)],check=True,capture_output=True)
    d=s.plan_pk(config(),72311,original,tmp_path/'plan')
    assert d['allocation']['field']['eligible']==517 and d['allocation']['state']['eligible']==90
    assert d['allocation']['field']['scheduled']==d['allocation']['state']['scheduled']==1
    assert s.verify_pk(tmp_path/'plan')==d
    (tmp_path/'plan/case_001.json').write_text('{}')
    with pytest.raises(ValueError):s.verify_pk(tmp_path/'plan')


def test_timeout_process_real_no_radio(tmp_path):
    result=s.bounded([sys.executable,'-c','import time;time.sleep(10)'],tmp_path/'log',time.monotonic()+.15,None)
    assert result['started'] and result['timed_out']


def test_no_firmware_attestation(design,tmp_path):
    root,d=design
    with pytest.raises(ValueError,match='firmware'):s.run_slot(root,d,'bsfuzzer_passkey',72311,tmp_path/'serial','/dev/ttyACM0',True,'jw')
    assert not list((root/'runs').iterdir())


def fake_pk(monkeypatch,tmp_path,*,failed_ref=False,stop=False):
    original=tmp_path/'original';original.mkdir();e.write_json(original/'summary.json',{})
    chosen=[{'kind':'original_field','id':1},{'kind':'original_state_early','id':2}]
    monkeypatch.setattr(s,'pk_document',lambda cfg,seed,orig:dict(configuration=cfg,seed=seed,selected=chosen,original_plan=str(original),allocation={b:dict(requested=1,eligible=1,scheduled=1,unfilled=0) for b in ('field','state')}))
    plan=tmp_path/'plan';s.plan_pk(config(),72311,original,plan)
    serial=tmp_path/'serial';serial.write_text('old\n')
    monkeypatch.setattr(s,'pk_environment',lambda port:{})
    monkeypatch.setattr(s.jw,'SERIAL_TAIL_SECONDS',0)
    monkeypatch.setattr(s,'bounded',lambda cmd,log,deadline,env:(Path(log).write_text('GATE: READY OFFLINE\n'),dict(returncode=0,timed_out=False,started=True))[1])
    def reference(*args):
        if failed_ref:raise ValueError('no device evidence')
        return {'device':'fake'}
    monkeypatch.setattr(s,'reference_review',reference)
    def inspect(*args):
        return dict(status='stopped' if stop else 'completed',attempted=None if stop else True,source=None,coverage=None,native_host_coverage=None,reason='mock timeout' if stop else None)
    monkeypatch.setattr(s,'inspect_pk_case',inspect)
    return plan,serial


@pytest.mark.parametrize('failed_ref,stop,expected',[(False,False,(2,2,2,0,0)),(True,False,(0,0,0,2,0)),(False,True,(1,0,0,1,1))])
def test_pk_ledger_with_simulated_io(monkeypatch,tmp_path,failed_ref,stop,expected):
    plan,serial=fake_pk(monkeypatch,tmp_path,failed_ref=failed_ref,stop=stop)
    out=tmp_path/'run';campaign,_,_,rows=s.run_pk(plan,out,serial,'/dev/null')
    counts=campaign['counts']
    assert tuple(counts[k] for k in ('started','completed','attempted','not_attempted','attempt_unknown'))==expected
    assert counts['scheduled']==2 and counts['attempted']+counts['not_attempted']+counts['attempt_unknown']==2
    assert s.review_pk(out)[0]==campaign
    assert all(r['end_offset_ns'] is None for r in rows if not r['started'])
    (out/'summary.json').write_text('{}')
    with pytest.raises(ValueError,match='summary differs'):s.review_pk(out)


def test_collection_missing_slots(design,tmp_path):
    root,d=design;report=s.collect(root,d,tmp_path/'collection')
    assert len(report['missing_slots'])==4 and report['mapped_case_count']==0
    assert all(x['statistics']['transition_fraction']['n_seeds']==0 for x in report['aggregates'].values())
    assert s.verify_collection(tmp_path/'collection')[2]==report
    (tmp_path/'collection/campaigns.csv').write_text('changed')
    with pytest.raises(ValueError,match='changed'):s.verify_collection(tmp_path/'collection')


def test_actual_jw_orchestration_collection_score_and_plots(tmp_path,monkeypatch):
    import importlib.util
    from types import SimpleNamespace
    def fixture(file,name):
        spec=importlib.util.spec_from_file_location(name,s.ROOT/file)
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
    f=fixture('tests/generation/test_execution.py','stage55_exec_fixture')
    ref=fixture('tests/pairing/test_stage3310_justworks_trace.py','stage55_ref_fixture')
    root=s.init(tmp_path/'design',config(),'development',3,[],setup());root,d=s.design(root)
    s.generation(root,d,'template',72311)
    s.plan_slot(root,d,'template_justworks',72311)
    serial=tmp_path/'serial';serial.write_text('old history\n')
    def child(command,log,env,timeout):
        if log.name=='host.log':
            log.write_text(ref.HOST)
            with serial.open('a') as stream:stream.write(ref.DEVICE)
            return {'status':'returned','returncode':0}
        item=e.read_json(log.parent/'case.json');log.write_text('synthetic only\n')
        process,_=f.execute_fixture(log.parent,item['candidate'])
        with serial.open('a') as stream:stream.write(f'I (11) SEC_GATTS_DEMO: Connected, conn_id 0, remote {f.CENTRAL}\n')
        return process
    monkeypatch.setattr(p.jw,'subprocess_case',child);monkeypatch.setattr(p.jw,'SERIAL_TAIL_SECONDS',0)
    for name in c.STATE_PACKETS:
        short=name.removeprefix('smp_')
        if short not in f.PACKETS:f.PACKETS[short]=f.ll(100+len(f.PACKETS))
    monkeypatch.setattr(f,'packet_name',lambda data:next((name for name,packet in f.PACKETS.items() if f.frame(packet)['kind']==f.frame(data)['kind'] and f.frame(packet)['code']==f.frame(data)['code']),None))
    summary=s.run_slot(root,d,'template_justworks',72311,serial,'/dev/null',True,'jw')
    assert summary['total']['completed']==2
    col=tmp_path/'collection';report=s.collect(root,d,col)
    assert len(report['runs'])==1 and report['mapped_case_count']==2 and len(report['missing_slots'])==3
    assert report['runs'][0]['common_state_lower_bound']==1/15 and report['runs'][0]['comparable_transition_fraction'] is None
    import csv
    with (col/'campaigns.csv').open(newline='') as f:row=next(csv.DictReader(f))
    assert row['observed_state_count']=='1' and row['union_state_denominator']=='15'
    assert row['union_transition_denominator']=='27' and row['comparable_transition_fraction']==''
    assert row['evidence_available']=='2' and row['evidence_missing_started']=='0'

    assert s.verify_collection(col)[2]==report
    from Comparison.demo import FIELD,STATE,_mock_llm
    from Comparison.runner import execute,prepare_labels
    assert s.evaluate(col,'prepare',tmp_path/'scope')==0
    scopes=e.read_rows(tmp_path/'scope/scope_template.jsonl')
    for row in scopes:row.update(decision='exclude',reviewer='SYNTHETIC ONLY',rationale='Not real observations')
    scope=tmp_path/'scopes.jsonl';e.write_rows(scope,scopes)
    labels=tmp_path/'labels.jsonl';prepare_labels(col/'sources.json',FIELD,STATE,scope,labels)
    # The paid path must freeze the reviewed inputs even in development.
    from scripts import paired_validation
    live_out=root/'validation'/'synthetic_transport_check'
    with pytest.raises(ValueError,match='live labels'):
        s.evaluate(col,'validate',live_out,scope,limit=2)
    assert s.budget_status(root,d)['validation']['reserved']==0
    def fake_paid(cmd):
        assert '--labels' not in cmd  # no ground-truth leakage into prediction
        assert s.budget_status(root,d)['validation']['reserved']==2
        receipt=e.read_json(root/'reservations'/(c.digest(['labels',str(live_out)])+'.labels'))
        assert receipt['labels_sha256']==c.file_hash(labels)
        assert receipt['scopes_sha256']==c.file_hash(scope)
        assert receipt['scope_content_sha256']==c.digest({x['case_id']:x for x in scopes})
        live_out.mkdir()
        e.write_json(live_out/'transport_summary.json',{'observed_requests':1,'request_budget':2})
        return 0
    monkeypatch.setattr(paired_validation,'main',fake_paid)
    assert s.evaluate(col,'validate',live_out,scope,limit=2,labels=labels)==0
    assert s.budget_status(root,d)['validation']['remaining']==3
    bound_manifest={'scopes_sha256':c.digest({x['case_id']:x for x in scopes})}
    s.check_live_score_receipt(root,col,live_out,labels,bound_manifest)
    with pytest.raises(ValueError,match='changed after freeze'):
        s.check_live_score_receipt(root,col,live_out,labels,{'scopes_sha256':'wrong'})
    original_label_bytes=labels.read_bytes();labels.write_bytes(original_label_bytes+b'\n')
    with pytest.raises(ValueError,match='changed after freeze'):
        s.check_live_score_receipt(root,col,live_out,labels,bound_manifest)
    labels.write_bytes(original_label_bytes)
    (live_out/'transport_summary.json').write_text('{"observed_requests":3,"request_budget":2}')
    with pytest.raises(ValueError,match='transport budget'):
        s.check_live_score_receipt(root,col,live_out,labels,bound_manifest)
    validation=tmp_path/'validation';execute(col/'sources.json',FIELD,STATE,validation,scopes_path=scope,mode='mock',evaluator=_mock_llm)
    scored=s.score(col,validation,labels,tmp_path/'score')
    assert scored['groups']['pooled_all']['labeled_binary_cases']==0
    analysis=e.read_json(tmp_path/'score/campaign_analysis.json')
    assert analysis['fault_curves'][0]['unresolved_or_excluded']==2
    assert analysis['fault_curves'][0]['reviewed_binary_cases']==0
    assert (tmp_path/'score/primary_metrics_by_configuration_seed.csv').is_file()
    if importlib.util.find_spec('matplotlib') is not None:
        plots=s.figures(col,tmp_path/'figures',tmp_path/'score')
        assert 'state_growth_elapsed_seconds' in plots and 'validator_accuracy' not in plots


@pytest.mark.parametrize('name,firmware', [('bsfuzzer_justworks','jw'),('bsfuzzer_passkey','pk')])
def test_launch_receipt_all_fields_bound(design,tmp_path,name,firmware):
    root,d=design;key=s.slot(d,name,72311)
    plan=tmp_path/'plan';plan.mkdir();e.write_json(plan/'plan.json',{'fixture':True})
    receipt={'format':'stage55-launch-1','design_sha256':c.file_hash(root/'design.json'),
             'slot':key,'partition':'development','plan_sha256':c.file_hash(plan/'plan.json'),
             'firmware_attestation':firmware,'port':'/dev/null','started_utc':e.utc()}
    s.check_launch_receipt(root,d,key,name,plan,receipt)
    for field in receipt:
        bad=receipt.copy();bad[field]='' if field=='port' else 'INVALID'
        # Lexical UTC check needs a value before design creation.
        if field=='started_utc':bad[field]='2000-01-01T00:00:00+00:00'
        with pytest.raises(ValueError,match='launch/design mismatch'):
            s.check_launch_receipt(root,d,key,name,plan,bad)
        bad=receipt.copy();del bad[field]
        with pytest.raises(ValueError,match='launch/design mismatch'):
            s.check_launch_receipt(root,d,key,name,plan,bad)


def test_primary_seed_metrics_known_answers():
    # Seed 1 has one correct of two; seed 2 has one correct of one.
    # One asymmetric label and one unresolved label never enter primary counts.
    seeds=[72311,72322,72333];name='bsfuzzer_justworks'
    joined=[];mapping=[]
    for idx,(seed,truth,oracle,llm,evidence) in enumerate([
        (72311,'FAIL','FAIL','INCONCLUSIVE','common_reviewed'),
        (72311,'PASS','ERROR','PASS','common_reviewed'),
        (72322,'PASS','PASS','FAIL','common_reviewed'),
        (72322,'FAIL','FAIL','FAIL','asymmetric_reviewed'),
        (72322,'UNRESOLVED','PASS','PASS','common_reviewed')]):
        key=str(idx);mapping.append(dict(case_id=key,seed=seed,configuration=name))
        joined.append(dict(case_id=key,eligible=True,label=truth,evidence_class=evidence,
                           oracle_verdict=oracle,llm_verdict=llm,llm_guarded_verdict=llm,
                           llm_automatic_verdict=llm))
    rows,stats=s.primary_seed_metrics(joined,mapping,seeds)
    def get(seed,view):return next(x for x in rows if x['configuration']==name and x['seed']==seed and x['validator']==view)
    a=get(72311,'oracle');b=get(72311,'llm')
    assert a['n']==2 and a['accuracy']==.5 and a['true_positive']==1 and a['error_rate']==.5
    assert b['accuracy']==.5 and b['missed_violations']==1 and b['abstention_rate']==.5
    assert get(72322,'oracle')['n']==1 and get(72322,'oracle')['source_cases']==3
    assert get(72333,'oracle')['accuracy'] is None
    assert stats[name]['oracle']['mean']==.75 and stats[name]['llm']['mean']==.25
    assert stats[name]['oracle']['missing_seeds']==[72333]
    assert stats[name]['oracle_minus_llm_accuracy']['mean']==.5
    assert stats['template_justworks']['oracle']['n_seeds']==0
    with pytest.raises(ValueError,match='scored population'):
        s.primary_seed_metrics(joined,mapping+mapping[:1],seeds)
