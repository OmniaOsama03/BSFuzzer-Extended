"""Stage 5.3 tests: real inherited loop with synthetic I/O, never BLE or API."""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from srcs.Generation import candidates as c, execution as e
from srcs.Oracle.adapters.campaign_timeline import frame, baseline_frame
from scripts import stage53_execute as cli
from scripts import stage5_generate as gen

ROOT = cli.ROOT
CENTRAL = 'c2:00:00:00:00:01'
AA = 0x12345678
BASE_REQUEST = bytes.fromhex('04000d100f0f')


def field(generator='template', index=1, value='0D'):
    return c.candidate(generator, 72311, 'field', index,
                       [c.FIELD_PACKET, c.FIELD_LAYER, 'authentication', value])


def state(generator='template', index=1, path=c.BASE_PATH, target=None):
    return c.candidate(generator, 72311, 'state', index,
                       {'packet_name': target or path[-1], 'path': ','.join(path)})


def test_identity_hex_and_state_target_labels():
    a, b = e.identities(field(value='0D')), e.identities(field('direct_llm', value='0d'))
    assert a['exact_case_sha256'] != b['exact_case_sha256']
    assert a['normalized_definition_sha256'] == b['normalized_definition_sha256']
    assert a['execution_actions_sha256'] == b['execution_actions_sha256']
    x, y = e.identities(state()), e.identities(state(target=c.BASE_PATH[0]))
    assert x['normalized_definition_sha256'] != y['normalized_definition_sha256']
    assert x['execution_actions_sha256'] == y['execution_actions_sha256']
    assert x['execution_actions_sha256'] != e.identities(state(path=c.BASE_PATH[::-1]))['execution_actions_sha256']


def test_fixed_schedule_keeps_duplicate_occurrences_and_never_replaces():
    inventories = {g: [field(g), field(g, 2), state(g)] for g in c.GENERATORS}
    rows = e.select(inventories, c.GENERATORS, 2, 1)
    assert len(rows) == 9
    assert [r['number'] for r in rows] == list(range(1, 10))
    assert [r['candidate']['generator'] for r in rows] == ['bsfuzzer']*2+['direct_llm']*2+['template']*2+list(c.GENERATORS)
    assert len({r['execution_actions_sha256'] for r in rows}) == 2
    assert len({r['candidate']['candidate_id'] for r in rows}) == 9
    with pytest.raises(ValueError, match='fewer'):
        e.select(inventories, c.GENERATORS, 3, 1)
    with pytest.raises(ValueError):
        e.select(inventories, c.GENERATORS, True, 1)


@pytest.mark.parametrize('offset', range(6))
@pytest.mark.parametrize('replacement', [0, 1, 13, 255])
def test_field_fidelity_at_each_byte(offset, replacement):
    row = c.candidate('template', 1, 'field', 1,
                      [c.FIELD_PACKET, c.FIELD_LAYER, c.FIELDS[offset], f'{replacement:02X}'])
    before = bytes(range(6))
    after = before[:offset]+bytes([replacement])+before[offset+1:]
    result = e.field_check(row, before, after)
    assert result['changed'] == (replacement != offset)
    assert result['replacement_hex'] == f'{replacement:02x}'
    wrong = bytearray(after); wrong[(offset+1)%6] ^= 1
    with pytest.raises(ValueError, match='differs'):
        e.field_check(row, before, bytes(wrong))


def inherited_class():
    # Compile the REAL class with dependency stubs, exactly as the preexisting
    # Stage 2 accounting tests. No rewritten loop or hardware imports.
    path = ROOT/'tests/mutation_execution/test_fuzz_session_accounting.py'
    spec = importlib.util.spec_from_file_location('stage53_legacy_fixture', path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod.class_under_test({(c.FIELD_LAYER, f): 8 for f in c.FIELDS})


def ll(code, payload=b''):
    body = bytes([code])+payload
    return AA.to_bytes(4, 'little') + bytes([3,len(body)]) + body + b'\x00'*3


def smp(code, payload):
    body = (len(payload)+1).to_bytes(2,'little')+b'\x06\x00'+bytes([code])+payload
    return AA.to_bytes(4,'little')+bytes([2,len(body)])+body+b'\x00'*3


PACKETS = {'ll_version_ind_pkt':ll(12,b'\x00'*5), 'll_feature_req_pkt':ll(8,b'\x00'*8),
           'll_length_req_pkt':ll(20,b'\x00'*8), 'pairing_request_pkt':smp(1, BASE_REQUEST),
           'll_ping_req_pkt':ll(18), 'll_terminate_ind_pkt':ll(2,b'\x13')}


def packet_name(data):
    record = frame(data)
    return {('control',12):'ll_version_ind_pkt', ('control',8):'ll_feature_req_pkt',
            ('control',20):'ll_length_req_pkt', ('control',18):'ll_ping_req_pkt',
            ('control',2):'ll_terminate_ind_pkt', ('smp',1):'pairing_request_pkt'}[record['kind'],record['code']]


class FakePacket:
    def __init__(self): self.payload = bytearray(BASE_REQUEST)
    def getlayer(self, name): assert name == c.FIELD_LAYER; return self
    def setfieldval(self, name, value): self.payload[c.FIELDS.index(name)] = value[0]


class FakeDriver:
    def __init__(self, fail_at=None): self.sent=[]; self.fail_at=fail_at; self.event_counter=1
    def raw_send(self, data):
        self.sent.append(data)
        if len(self.sent) == self.fail_at: raise RuntimeError('synthetic driver failure')
    def raw_receive(self): return smp(2, BASE_REQUEST)


class FakeSUL:
    def __init__(self, driver, setup_failure=False, wrong_wire=False, terminate=False):
        self.driver=driver; self.setup_failure=setup_failure; self.wrong_wire=wrong_wire; self.terminate=terminate
        self.packet_construction=SimpleNamespace(encrypted=False,ll_enc=SimpleNamespace(ll_encryption=False))
        self.master_address=CENTRAL; self.access_address=AA
    def pre(self):
        if self.setup_failure: raise ConnectionError('synthetic setup failure')
    def step(self,name):
        self.driver.raw_send(PACKETS[name]); self.driver.raw_receive()
        return 'll_terminate_ind_pkt' if self.terminate else 'empty'
    def get_packet(self,name): assert name==c.FIELD_PACKET; return FakePacket()
    def packet_send_received_fuzz(self, packet):
        data = smp(1, bytes(packet.payload))
        if self.wrong_wire: data = smp(1, bytes([99])+bytes(packet.payload[1:]))
        self.driver.raw_send(data); self.driver.raw_receive()
        return ['empty','empty']
    def post(self): self.driver.raw_send(PACKETS['ll_terminate_ind_pkt'])


def execute_fixture(directory, row, *, fail_at=None, setup_failure=False, wrong_wire=False, terminate=False, blocked=False):
    directory.mkdir(exist_ok=True)
    fields, states = e.legacy_inputs(row)
    e.write_json(directory/'fields.json',fields);e.write_json(directory/'states.json',states)
    journal=e.Journal(directory/'journal.jsonl'); driver=FakeDriver(fail_at)
    sul=FakeSUL(driver,setup_failure,wrong_wire,terminate)
    journal.add('worker_entered');journal.add('target_discovered',address='aa:bb:cc:dd:ee:ff',rat=1)
    observed=e.ObservedSession(row,sul,driver,journal,packet_name=packet_name,request_bytes=lambda p:bytes(p.payload),
                               frame=lambda data,plaintext:frame(data) if plaintext else baseline_frame(data))
    observed.install()
    session=inherited_class()(sul=sul,logger_handle='stage53_test',config_file=None,block_packet=(
        [{'packet_name':c.FIELD_PACKET,'packet_layer':c.FIELD_LAYER,'field_name':'authentication'}] if blocked else []),
        block_packet_truncated=[],block_packet_add=[],output_file_path=str(directory/'record.jsonl'),pairing_type='sc',resume_from=1)
    session.field_semseed_file_path=str(directory/'fields.json');session.state_semseed_file_path=str(directory/'states.json')
    session.semfuzz_xml_path='synthetic-widths'
    try:
        session.fuzz()
        journal.add('worker_fuzz_returned')
        process={'status':'returned','returncode':0}
    except Exception:
        process={'status':'failed','returncode':1}
    finally:
        journal.add('driver_closed');journal.close()
    return process, driver


@pytest.mark.parametrize('generator',c.GENERATORS)
@pytest.mark.parametrize('branch',['field','state'])
def test_actual_inherited_loop_same_adapter(tmp_path,generator,branch):
    row=field(generator) if branch=='field' else state(generator,path=(c.BASE_PATH[0],c.BASE_PATH[0],c.BASE_PATH[-1]))
    item={'number':1,'candidate':row,**e.identities(row)}
    process,driver=execute_fixture(tmp_path,row)
    assert process['status']=='returned'
    result=cli.inspect_case(tmp_path,item,process,None)
    assert result['status']=='completed' and result['attempted'] is True and result['exported']
    assert result['field_attempt_changed'] is (False if branch=='field' else None)
    assert result['evidence']['driver_attempted_steps']==len(e.expected_steps(row))
    assert result['evidence']['host_rx_records']==len(e.expected_steps(row))
    assert len(driver.sent)==len(e.expected_steps(row))+1 # cleanup is not a candidate step
    assert result['serial_capture_error'] and result['device_state_evidence']=='unavailable'
    assert result['legacy_normalizable']
    assert not result['evidence']['observation_complete']


@pytest.mark.parametrize('scenario,attempted,changed,status',[
    ('setup_failure',False,None,'failed'), ('fail_prefix',False,None,'failed'),
    ('fail_target',True,True,'failed'), ('wrong_wire',False,None,'failed'),
    ('terminate',False,None,'failed'), ('blocked',False,None,'runtime_skipped')])
def test_failure_and_no_hidden_replacements(tmp_path,scenario,attempted,changed,status):
    row=field(value='fe'); item={'number':1,'candidate':row,**e.identities(row)}
    kw={'setup_failure':{'setup_failure':True},'fail_prefix':{'fail_at':1},'fail_target':{'fail_at':4},
        'wrong_wire':{'wrong_wire':True},'terminate':{'terminate':True},'blocked':{'blocked':True}}[scenario]
    process,driver=execute_fixture(tmp_path,row,**kw)
    result=cli.inspect_case(tmp_path,item,process,None)
    assert result['status']==status and result['attempted'] is attempted
    assert result['field_attempt_changed'] is changed and not result['exported']
    if scenario=='wrong_wire':assert len(driver.sent)==3
    if scenario=='blocked':assert not driver.sent


def test_tampered_legacy_result_not_exported(tmp_path):
    row=field(value='fe'); item={'number':1,'candidate':row,**e.identities(row)}
    process,_=execute_fixture(tmp_path,row)
    path=tmp_path/'record.jsonl';record=e.read_rows(path)[0];record['mutation']=record['mutation'].replace('fe','ff')
    path.unlink();e.write_rows(path,[record])
    result=cli.inspect_case(tmp_path,item,process,None)
    assert result['status']=='evidence_error' and result['attempted'] and not result['exported']


def test_truncated_journal_does_not_become_negative_attempt(tmp_path):
    row=field(); item={'number':1,'candidate':row,**e.identities(row)}
    process,_=execute_fixture(tmp_path,row)
    with (tmp_path/'journal.jsonl').open('a') as f:f.write('{')
    result=cli.inspect_case(tmp_path,item,{'status':'timed_out','returncode':None},None)
    assert result['status']=='timed_out' and result['attempted'] is None and not result['exported']


def test_independent_counts_with_known_denominators(tmp_path):
    inventory={'template':[field(index=1),field(index=2,value='fe'),field(index=3),field(index=4),state()]}
    schedule=e.select(inventory,['template'],4,1)
    results=[]
    for item in schedule[:3]:
        p=tmp_path/str(item['number']); process,_=execute_fixture(p,item['candidate'],fail_at=4 if item['number']==2 else None)
        results.append(cli.inspect_case(p,item,process,None))
    results.append(cli.not_started(schedule[3],'test_stop'))
    last=cli.not_started(schedule[4],'test_stop');last.update(started=True,status='timed_out',attempted=None)
    results.append(last)
    counts=e.summarize(results,schedule)['total']
    assert {k:counts[k] for k in ('scheduled','started','attempted','not_attempted','attempt_unknown','completed','not_started',
            'field_attempts_changed','field_attempts_unchanged','field_attempts_change_unknown','exported_legacy_records')} == {
            'scheduled':5,'started':4,'attempted':3,'not_attempted':1,'attempt_unknown':1,'completed':2,'not_started':1,
            'field_attempts_changed':1,'field_attempts_unchanged':2,'field_attempts_change_unknown':0,'exported_legacy_records':2}
    assert sum(counts['status_counts'].values())==5
    with pytest.raises(ValueError):e.summarize(results[:-1],schedule)
    with pytest.raises(ValueError):e.summarize(results[::-1],schedule)


def test_serial_boundaries_and_no_stale_data(tmp_path):
    path=tmp_path/'serial';path.write_bytes(b'old partial')
    start=e.serial_start(path)
    with path.open('ab') as f:f.write(b' completed\nnew complete\nnew partial')
    assert e.complete_serial_lines(e.serial_delta(path,start),start['at_line_boundary'])==b'new complete\n'
    path.write_bytes(b'different'+b'x'*50)
    with pytest.raises(ValueError,match='prefix changed'):e.serial_delta(path,start)


def test_offline_plan_real_generation_and_tampering(tmp_path):
    source=tmp_path/'source';source.mkdir()
    assert gen.main(['--generator','bsfuzzer','--seed','72311','--out',str(source/'original')])==0
    assert gen.main(['--generator','template','--seed','72311','--field-count','4','--state-count','4','--out',str(source/'template')])==0
    plan_dir=tmp_path/'plan'
    plan=cli.make_plan(source,plan_dir,['bsfuzzer','template'],1,1)
    assert len(plan['schedule'])==4 and cli.verify_plan(plan_dir)==plan
    # A snapshot is independent of an original folder disappearing.
    (source/'template/candidates.jsonl').unlink()
    assert cli.verify_plan(plan_dir)==plan
    p=plan_dir/'generation/template/candidates.jsonl'; p.write_text(p.read_text()+'\n')
    with pytest.raises(ValueError,match='artifact changed'):cli.verify_plan(plan_dir)


def test_missing_hardware_ack_fails_before_output(tmp_path):
    output=tmp_path/'run'
    assert cli.main(['run','--plan',str(tmp_path/'missing'),'--out',str(output),'--serial-log',str(tmp_path/'missing')])==2
    assert not output.exists()


def test_exports_native_records_and_join_existing_adapter(tmp_path,monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT/'srcs'))
    from Comparison.inputs import load_cases
    out=tmp_path/'run';out.mkdir();(out/'cases').mkdir()
    schedule=e.select({'template':[field(index=1,value='fe'),field(index=2,value='fe'),state()]},['template'],2,1)
    outcomes=[]
    for item in schedule:
        p=out/'cases'/f"case_{item['number']:03d}"
        process,_=execute_fixture(p,item['candidate'],fail_at=1 if item['number']==3 else None)
        outcomes.append(cli.inspect_case(p,item,process,None))
    manifest={'run_id':'synthetic-s53','generators':['template'],'seed':72311,'schedule':schedule}
    assert cli.exports(out,manifest,outcomes,write=True)==2
    assert cli.exports(out,manifest,outcomes,write=False)==2
    cases=load_cases(out/'sources.json');mapping=e.read_rows(out/'trace_mapping.jsonl')
    assert [r['info']['case_id'] for r in cases]==[r['case_id'] for r in mapping]
    assert len({r['execution_id'] for r in mapping})==2
    assert len({r['execution_actions_sha256'] for r in mapping})==1
    assert all(r['info']['partition']=='development' and r['trace'] is not None for r in cases)
    assert all(not step['observation_complete'] for r in cases for step in r['trace']['steps'])
    assert (out/'template_records.jsonl').read_bytes()==b''.join((out/'cases'/f'case_{i:03d}'/'record.jsonl').read_bytes() for i in (1,2))


def synthetic_direct_generation(tmp_path, monkeypatch):
    """Persist realistic saved provider JSON; not a real API receipt."""
    from srcs.Generation import generators as g
    from srcs.Comparison.pilot_usage import summarize
    source=tmp_path/'direct'
    def fake_generate(out,seed,field_count,state_count,max_requests):
        requested={'field':field_count,'state':state_count}
        e.write_json(out/'requests.json',{b:g.request_parameters(b,n) for b,n in requested.items() if n})
        rows=[]; receipts=[]; events=[]
        for branch,n in requested.items():
            if not n:continue
            proposals=[(field(value='fe') if branch=='field' else state())['raw']]*n
            content=json.dumps({'candidates':proposals})
            usage={'prompt_tokens':11,'completion_tokens':7,'total_tokens':18}
            e.write_json(out/f'{branch}_response.json',{'model':g.MODEL,'usage':usage,
                         'choices':[{'finish_reason':'stop','message':{'content':content}}]})
            receipt={'branch':branch,'requested':n,'status':'parsed','parsed_proposals':n,'sdk_model':g.MODEL,
                     'sdk_usage':{'input_tokens':11,'output_tokens':7,'total_tokens':18},
                     'usage_reconciled':True,'observed_requests':1}
            e.write_json(out/f'{branch}_receipt.json',receipt);receipts.append(receipt)
            events.append({'kind':'generation','model':g.MODEL,'usage_status':'reported',**receipt['sdk_usage']})
            rows.extend(g.parse_response(content,branch,n,seed)[0])
        e.write_json(out/'transport_usage.json',events)
        transport=summarize(events,e.read_json(gen.PRICES)['models']);transport.update(usage_verified=True,
                   blocked_requests=0,request_budget=max_requests)
        e.write_json(out/'transport_summary.json',transport)
        return rows,receipts,transport,True
    monkeypatch.setenv('OPENAI_API_KEY','synthetic-not-a-real-key')
    monkeypatch.setattr(gen,'package_version',lambda name:'synthetic')
    monkeypatch.setattr(gen,'direct_generate',fake_generate)
    assert gen.main(['--generator','direct_llm','--seed','72311','--field-count','2','--state-count','2',
                     '--live','--max-api-requests','2','--out',str(source)])==0
    return source


def test_direct_saved_response_and_usage_reconstructed(tmp_path,monkeypatch):
    source=synthetic_direct_generation(tmp_path,monkeypatch)
    rows,_=cli.load_generation(source,'direct_llm')
    assert len(rows)==4
    # Even if a casual edit also updates the outer hash, internal usage
    # accounting must still agree with the saved response and transport events.
    path=source/'field_response.json';raw=e.read_json(path);raw['usage']['total_tokens']=99
    path.unlink();e.write_json(path,raw)
    summary=source/'summary.json';doc=e.read_json(summary);doc['artifact_sha256'][path.name]=c.file_hash(path)
    summary.unlink();e.write_json(summary,doc)
    with pytest.raises(ValueError,match='usage differs'):cli.load_generation(source,'direct_llm')


@pytest.mark.parametrize('stop_at',[None,2])
def test_parent_run_review_exports_and_stop(tmp_path,monkeypatch,stop_at):
    # The entire parent orchestration is real. Its subprocess launch is
    # replaced with a fixture; no actual BLE/firmware/API is used.
    source=tmp_path/'source';source.mkdir()
    assert gen.main(['--generator','bsfuzzer','--seed','72311','--out',str(source/'original')])==0
    assert gen.main(['--generator','template','--seed','72311','--field-count','4','--state-count','4','--out',str(source/'template')])==0
    synthetic_direct_generation(source,monkeypatch)
    plan_dir=tmp_path/'plan';plan=cli.make_plan(source,plan_dir,list(c.GENERATORS),1,1)
    assert len(plan['schedule'])==6
    # Fixture reference text is the existing independently reviewed format.
    path=ROOT/'tests/pairing/test_stage3310_justworks_trace.py'
    spec=importlib.util.spec_from_file_location('s53_reference_fixture',path)
    fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
    serial=tmp_path/'serial.log';serial.write_bytes(b'old history\n')
    calls=[]
    def fake_subprocess(command,log_path,env,timeout):
        assert 'OPENAI_API_KEY' not in env and env['BSFUZZ_PAIRING_TYPE']=='sc'
        if log_path.name=='host.log':
            log_path.write_text(fixture.HOST)
            with serial.open('a') as f:f.write(fixture.DEVICE)
            return {'status':'returned','returncode':0}
        directory=log_path.parent;item=e.read_json(directory/'case.json');calls.append(item['number'])
        log_path.write_text('synthetic fixture, no hardware\n')
        # Original and template may use any field, so our fixture must honor
        # the actual generator output, not substitute a more convenient case.
        process,_=execute_fixture(directory,item['candidate'],fail_at=1 if item['number']==stop_at else None)
        with serial.open('a') as f:f.write(f'I (11) SEC_GATTS_DEMO: Connected, conn_id 0, remote {CENTRAL}\n')
        return process
    monkeypatch.setattr(cli,'subprocess_case',fake_subprocess)
    monkeypatch.setattr(cli,'SERIAL_TAIL_SECONDS',0)
    # Existing original first state may use a broader state packet. The fake
    # driver supports all logical names for the synthetic orchestration test.
    # The test intentionally keeps this fixture local, not hardware evidence.
    monkeypatch.setattr(sys.modules[__name__], 'PACKETS', dict(PACKETS))
    for name in c.STATE_PACKETS:
        short=name.removeprefix('smp_')
        if short not in PACKETS:
            # No use in hardware; represent additional logical fixture commands
            # with distinct opaque LL codes for stable packet-name reconstruction.
            PACKETS[short]=ll(100+len(PACKETS))
    monkeypatch.setattr(sys.modules[__name__],'packet_name',lambda data: next(
        (name for name,packet in PACKETS.items() if frame(packet)['kind']==frame(data)['kind'] and
         frame(packet)['code']==frame(data)['code']),None))
    out=tmp_path/'run'
    expected=0 if stop_at is None else 2
    assert cli.run(plan_dir,out,serial,Path('/dev/null').as_posix(),30,True,True)==expected
    summary=cli.review_run(out);counts=summary['total']
    assert counts['scheduled']==6 and not summary['reference_in_campaign_counts']
    assert counts['started']==(6 if stop_at is None else 2)
    assert counts['completed']==(6 if stop_at is None else 1)
    assert counts['not_started']==(0 if stop_at is None else 4)
    assert calls==list(range(1,counts['started']+1))
    assert counts['exported_legacy_records']==counts['completed']
    assert counts['device_state_evidence_available']==counts['started']
    # Read-only partial accounting without changing artifacts or exporting.
    (out/'summary.json').unlink()
    partial=cli.review_partial(out)
    assert partial['total']['scheduled']==6 and partial['total']['completed']==counts['completed']
    assert partial['total']['exported_legacy_records']==0
    assert partial['campaign_status']=='parent_incomplete'


def test_real_vendored_stack_with_fake_driver(tmp_path):
    """Real SUL + Fuzz_Session + vendored Scapy; only setup/I/O mocked.

    This is an offline packet-construction compatibility check, not hardware
    verification. Missing dependency skips in the authoring container only.
    """
    import subprocess
    script = r'''
import importlib.util, sys, tempfile
from pathlib import Path
for dependency in ('crcmod','serial','Crypto','colorama','langchain_core','langchain_openai','langchain_community'):
    if importlib.util.find_spec(dependency) is None:
        print('MISSING '+dependency); sys.exit(77)
from scripts import stage53_execute as cli
from srcs.Generation import candidates as c, execution as e
from srcs.Oracle.adapters.campaign_timeline import frame,baseline_frame
cli.runtime_paths()
from scapy.compat import raw
from scapy.layers.bluetooth4LE import BTLE
from BSFuzz.srcs.Packet_Process.Out_map import get_map
from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
from BSFuzz.srcs.Test_Seq_Generation.SemFuzz import Fuzz_Session
from BSFuzz.srcs.Config_File.Esp32 import config
from BSFuzz.srcs.Send_Packet import Bluetooth_SUL as sul_module
import scapy
assert '/libs/scapy/' in scapy.__file__.replace('\\','/')
sul_module.sleep = lambda n: None
class Driver:
    def __init__(self): self.sent=[];self.event_counter=0
    def send(self,pkt,*args,**kwargs): return self.raw_send(raw(pkt))
    def raw_send(self,data): self.sent.append(bytes(data))
    def raw_receive(self): return None
    def contains_more_data(self,ignored): return True
    def reset(self): raise AssertionError('unexpected reset')
rows=[]
for i,f in enumerate(c.FIELDS,1):
    rows.append(c.candidate('template',72311,'field',i,[c.FIELD_PACKET,c.FIELD_LAYER,f,'00']))
# Exercise every statically admitted packet token as an exact singleton path.
# A singleton avoids mixing a link-changing operation with a later step.
for i,name in enumerate(c.STATE_PACKETS,1):
    rows.append(c.candidate('template',72311,'state',i,{'packet_name':name,'path':name}))
for i,row in enumerate(rows):
    directory=Path(sys.argv[1])/str(i);directory.mkdir()
    d=Driver();device=config.device
    sul=Bluetooth_SUL(d,'76:11:B6:3E:4F:DF',device['iat'],1,device['role'],device['rx_len'],device['tx_len'],
                      'test_s53_real',None,'ll_pkts',device['config_file'],return_handle_layer=['ll_pkts','smp_pkts'],
                      send_handle_layer=['ll_pkts','smp_pkts'],passkey_entry=False)
    # The constructor executed the actual packet setup. Do not establish a BLE link.
    sul.pre=lambda: None
    journal=e.Journal(directory/'journal.jsonl');journal.add('worker_entered');journal.add('target_discovered',address='76:11:B6:3E:4F:DF',rat=1)
    observed=e.ObservedSession(row,sul,d,journal,packet_name=lambda data:get_map('|'.join(BTLE(data).summary().split(' / '))),
        request_bytes=lambda p:bytes(p.getlayer(c.FIELD_LAYER)),frame=lambda data,plain:frame(data) if plain else baseline_frame(data))
    observed.install()
    fields,states=e.legacy_inputs(row);e.write_json(directory/'fields.json',fields);e.write_json(directory/'states.json',states)
    session=Fuzz_Session(sul=sul,logger_handle='test_s53_real',config_file=None,block_packet=config.fuzz['block_packet'],
        block_packet_truncated=config.fuzz['block_packet_truncated'],block_packet_add=config.fuzz['block_packet_add'],
        output_file_path=str(directory/'record.jsonl'),pairing_type='sc',resume_from=1)
    session.field_semseed_file_path=str(directory/'fields.json');session.state_semseed_file_path=str(directory/'states.json')
    session.semfuzz_xml_path=str(cli.gen.XML)
    try:
        session.fuzz()
        journal.add('worker_fuzz_returned');journal.add('driver_closed')
    finally:journal.close()
    item={'number':i+1,'candidate':row,**e.identities(row)}
    result=cli.inspect_case(directory,item,{'status':'returned','returncode':0},None)
    assert result['status']=='completed', (row['raw'],result)
    assert result['evidence']['driver_attempted_steps']==len(e.expected_steps(row)),result
    assert not result['evidence']['observation_complete']
print('REAL VENDORED STACK OFFLINE CHECK PASS',len(rows))
'''
    result=subprocess.run([sys.executable,'-c',script,str(tmp_path)],cwd=ROOT,capture_output=True,text=True,timeout=180)
    if result.returncode==77:pytest.skip(result.stdout.strip())
    assert result.returncode==0,result.stdout[-3000:]+'\n'+result.stderr[-3000:]
    assert 'REAL VENDORED STACK OFFLINE CHECK PASS' in result.stdout
