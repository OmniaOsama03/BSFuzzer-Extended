"""Offline fixtures only; no test constitutes hardware or human approval."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from Oracle.adapters.campaign import (CampaignEvidenceError, CORRELATED, SERIAL, sha, project_observation)
from Oracle.adapters.campaign_wire import record_rx, parse_record
from Oracle.adapters.campaign_validation import (validate_campaign, _contract_map, contract_digest,
                                                   FIELD_RULES, WIRE_RULES, rule_id)
from Oracle.evaluator import evaluate
from test_stage41_campaign import campaign_folder, save, observation

ROOT = Path(__file__).resolve().parents[2]
DRAFTS = ROOT / 'rules' / 'round2' / 'proposed'
AA = 0x12345678
# Type name/module match the production driver's declared source convention,
# but the bytes and packets in this test are explicitly synthetic fixtures.
DriverFixture = type('NRF52Dongle', (), {'__module__': 'BSFuzz.libs.driver.NRF52_dongle'})

class PacketFixture:
    def __init__(self, code): self.code = code
    def haslayer(self, layer): return layer == 'SM_Hdr'
    def getlayer(self, layer): return self
    def getfieldval(self, field): return self.code


def pc(encrypted=False):
    return SimpleNamespace(access_address=AA, encrypted=encrypted,
                           ll_enc=SimpleNamespace(ll_encryption=encrypted))


def frame(sdu):
    return AA.to_bytes(4, 'little') + bytes([2, len(sdu)+4]) + len(sdu).to_bytes(2, 'little') + b'\x06\x00' + sdu + b'\x11\x22\x33'


def record(sdu, i=0, legacy=None):
    return record_rx(frame(sdu), PacketFixture(sdu[0]), DriverFixture(), pc(), i, i * 100, legacy)


def replace_probe(fixture, records=None, *, legacy_reason=6, correlated=True, errors=0):
    folder, child, events, summary, original = fixture
    probe_path = child / 'probe_result.json'
    probe = json.loads(probe_path.read_text())
    probe['observation'] = observation('SM_Failed', reason=legacy_reason)
    if records is not None:
        obs = probe['observation']
        obs['raw_frames_received'] = obs['active_link_frames_received'] = max(1, len(records)+errors)
        obs['oracle_rx_v1'] = {'records': records, 'capture_errors': errors}
    save(probe_path, probe)
    for event in events[1:]:
        event['probe_result_sha256'] = sha(probe_path.read_bytes())
    if correlated:
        # Independently read fixture serial bytes; not actual ESP32 hardware.
        log = folder.parent / 'serial-fixture.log'
        line = 'I (5) SEC_GATTS_DEMO: Connected, conn_id 0, remote aa:bb:cc:dd:ee:ff'
        log.write_text(line + '\n')
        events[-1].update(status=CORRELATED,
            device_identity_evidence={'event_kind': 'application_connected',
                'device_observed_central_address': 'aa:bb:cc:dd:ee:ff', 'device_log_verified_by': SERIAL,
                'source_log_path': str(log), 'original_esp32_line': line,
                'log_offset_before_case': 0, 'log_size_at_review': log.stat().st_size},
            review={'host_mechanism': 'PASS', 'device_address_correlation': 'MATCH'})
        snapshot = json.loads((folder/'manifest_snapshot.json').read_text())
        snapshot['stage339_evidence_mode'] = summary['stage339_evidence_mode'] = 'serial_file'
        summary['cases_device_identity_correlated'] = 1
        summary['cases_host_pass_identity_unverified'] = 0
        save(folder/'manifest_snapshot.json',snapshot)
        save(folder/'summary.json', summary)
    (folder/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
    return folder


def fixture_approved(tmp_path, numbers, edit=None):
    target = tmp_path / 'fixture-approved'; target.mkdir()
    for n in numbers:
        rid = rule_id(n)
        rule = json.loads((DRAFTS/(rid+'.json')).read_text())
        rule['status'] = 'approved'
        rule['review']['history'] = [{'decision':'approved', 'by':'SYNTHETIC TEST ONLY', 'on':'2026-12-04'}]
        if edit: edit(rule)
        save(target/(rid+'.json'),rule)
    return target


def results(report):
    return {r['rule_id']:r for r in report['cases'][0]['rule_results']}


def test_contract_registry_bound_to_exact_rules():
    contracts = _contract_map()
    assert len(contracts) == 16
    for rid, entry in contracts.items():
        assert contract_digest(json.loads((DRAFTS/(rid+'.json')).read_text())) == entry['rule_sha256']


@pytest.mark.parametrize('sdu,expected', [(b'\x05\x06', {'reason':6}),
    (b'\x02\x04\x00\x09\x10\x01\x02', {'iocap':4,'oob':0,'authentication':9,'max_key_size':16,'initiator_key_distribution':1,'responder_key_distribution':2}),
    (b'\x0e\x04', {'notification_type':4})])
def test_safe_bytes_and_digest_rechecked(sdu,expected):
    raw = record(sdu)
    decoded = parse_record(raw)
    assert decoded['fields'] == expected and decoded['full_frame_hash_rechecked']
    assert decoded['length'] == len(sdu)


@pytest.mark.parametrize('code', [3,4,6,7,8,9,10,12,13])
def test_crypto_and_identity_payloads_redacted(code):
    r = record(bytes([code])+b'\xaa'*16)
    assert r['safe_sdu_hex'] is None and r['safe_crc_hex'] is None
    assert 'aa'*16 not in json.dumps(r)
    assert not parse_record(r)['full_frame_hash_rechecked']
    assert parse_record(r)['length'] == 17


@pytest.mark.parametrize('kind', ['encrypted','wrong_driver','truncated','fragment','wrong_cid','wrong_address','wrong_opcode'])
def test_no_unsupported_frame_credit(kind):
    raw = bytearray(frame(b'\x05\x06')); packet = PacketFixture(5); driver = DriverFixture(); context = pc()
    if kind=='encrypted': context=pc(True)
    if kind=='wrong_driver': driver=object()
    if kind=='truncated': raw=raw[:-1]
    if kind=='fragment': raw[4]=1
    if kind=='wrong_cid': raw[8]=4
    if kind=='wrong_address': raw[0]^=1
    if kind=='wrong_opcode': packet=PacketFixture(3)
    assert record_rx(raw,packet,driver,context,0,1) is None


@pytest.mark.parametrize('key,value',[('source','tx'),('frame_index',True),('elapsed_ns',-1),('header_hex','00'*10),
    ('frame_sha256','a'*64),('code',2),('safe_sdu_hex','0507'),('safe_crc_hex','000000'),('host_plaintext_phase',False)])
def test_record_conflict(key,value):
    r=record(b'\x05\x06'); r[key]=value
    with pytest.raises(ValueError): parse_record(r)


def test_raw_and_legacy_reason_conflict(campaign_folder):
    folder=replace_probe(campaign_folder,[record(b'\x05\x04',legacy=0)])
    with pytest.raises(CampaignEvidenceError,match='reason conflicts'):
        validate_campaign(folder,DRAFTS,diagnostic=True)


def test_missing_raw_legacy_is_explicit_diagnostic_only(campaign_folder,tmp_path):
    folder=replace_probe(campaign_folder,None,correlated=False)
    report=validate_campaign(folder,DRAFTS,diagnostic=True)
    assert report['mode']=='draft_diagnostics' and report['rule_count']==76 and report['contract_count']==16
    assert results(report)[rule_id(13)]['verdict']=='PASS'
    assert results(report)[rule_id(79)]['verdict']=='INCONCLUSIVE'
    approved=fixture_approved(tmp_path,[13])
    report=validate_campaign(folder,approved)
    assert results(report)[rule_id(13)]['verdict']=='INCONCLUSIVE'


def test_approval_gate(campaign_folder,tmp_path):
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',legacy=0)])
    empty=tmp_path/'empty';empty.mkdir()
    for directory in (empty,DRAFTS):
        with pytest.raises(CampaignEvidenceError,match='approval gate'):
            validate_campaign(folder,directory)


@pytest.mark.parametrize('correlated',[True,False])
def test_attribution_gate_and_unsupported_fact(campaign_folder,tmp_path,correlated):
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',legacy=0)],correlated=correlated)
    approved=fixture_approved(tmp_path,[13,79,8])
    report=validate_campaign(folder,approved)
    by_id=results(report)
    assert by_id[rule_id(13)]['verdict']==('PASS' if correlated else 'INCONCLUSIVE')
    assert by_id[rule_id(79)]['verdict']==('PASS' if correlated else 'INCONCLUSIVE')
    assert by_id[rule_id(8)]['verdict']=='INCONCLUSIVE'
    assert 'confirm_matches' in by_id[rule_id(8)]['referenced_facts']
    assert report['cases'][0]['session_verdict']=='INCONCLUSIVE'
    assert not report['final_experiment_ready']


@pytest.mark.parametrize('reason,verdict',[(6,'PASS'),(0,'FAIL'),(255,'FAIL')])
def test_positive_and_negative_reason(campaign_folder,tmp_path,reason,verdict):
    folder=replace_probe(campaign_folder,[record(bytes([5,reason]),legacy=0)],legacy_reason=reason)
    approved=fixture_approved(tmp_path,[13,79])
    report=validate_campaign(folder,approved)
    assert results(report)[rule_id(13)]['verdict']==verdict
    assert results(report)[rule_id(79)]['verdict']=='PASS'
    assert results(report)[rule_id(13)]['occurrences'][0]['capture']['full_frame_hash_rechecked']


@pytest.mark.parametrize('n,code,expected',[(76,2,7),(77,3,17),(78,4,17),(79,5,2),(80,12,65),
    (81,13,17),(82,14,2),(83,8,17),(84,9,8),(85,10,17)])
@pytest.mark.parametrize('extra',[0,1])
def test_all_length_contracts(campaign_folder,tmp_path,n,code,expected,extra):
    sdu=bytes([code])+b'\x06'*(expected+extra-1)
    # Fixture's independent legacy failure event is not linked to a different opcode.
    r=record(sdu,legacy=0 if code==5 else None)
    folder=replace_probe(campaign_folder,[r])
    approved=fixture_approved(tmp_path,[n])
    report=validate_campaign(folder,approved)
    assert results(report)[rule_id(n)]['verdict']==('PASS' if extra==0 else 'FAIL')


@pytest.mark.parametrize('n,field_index,bad',[(1,4,6),(11,1,5),(12,2,2),(14,3,3)])
@pytest.mark.parametrize('invalid',[False,True])
def test_all_response_field_contracts(campaign_folder,tmp_path,n,field_index,bad,invalid):
    sdu=bytearray(b'\x02\x04\x00\x09\x10\x01\x02')
    if invalid: sdu[field_index]=bad
    folder=replace_probe(campaign_folder,[record(bytes(sdu))])
    approved=fixture_approved(tmp_path,[n])
    assert results(validate_campaign(folder,approved))[rule_id(n)]['verdict']==('FAIL' if invalid else 'PASS')


@pytest.mark.parametrize('notification,verdict',[(0,'PASS'),(4,'PASS'),(5,'FAIL')])
def test_keypress_contract(campaign_folder,tmp_path,notification,verdict):
    folder=replace_probe(campaign_folder,[record(bytes([14,notification]))])
    approved=fixture_approved(tmp_path,[75])
    assert results(validate_campaign(folder,approved))[rule_id(75)]['verdict']==verdict


def test_missing_source_and_changed_rule_fail_closed(campaign_folder,tmp_path):
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',legacy=0)])
    approved=fixture_approved(tmp_path,[13],edit=lambda rule:rule.update(description='changed'))
    report=validate_campaign(folder,approved)
    assert report['contract_count']==0 and results(report)[rule_id(13)]['verdict']=='INCONCLUSIVE'
    (folder.parent/'serial-fixture.log').unlink()
    report=validate_campaign(folder,DRAFTS,diagnostic=True)
    assert report['cases'][0]['host_attributed_frame_records']==0


def test_repeated_frames_not_deduplicated_and_error_not_hidden(campaign_folder,tmp_path):
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',i=0,legacy=0), record(b'\x05\x06',i=1)],errors=1)
    approved=fixture_approved(tmp_path,[13])
    report=validate_campaign(folder,approved)
    row=report['cases'][0]
    assert row['capture_errors']==1 and row['complete_smp_frame_records']==2
    assert len(results(report)[rule_id(13)]['occurrences'])==2
    assert results(report)[rule_id(13)]['verdict']=='INCONCLUSIVE'


def test_capture_accounting_tamper(campaign_folder):
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',i=9,legacy=0)])
    with pytest.raises(CampaignEvidenceError,match='order/counter'):
        validate_campaign(folder,DRAFTS,diagnostic=True)


def test_plaintext_capture_on_encrypted_source_refused():
    with pytest.raises(CampaignEvidenceError,match='encrypted'):
        project_observation({'outcome':'encrypted_raw_frames_only_no_smp_verdict','oracle_rx_v1':{}})


def test_generic_evaluator_does_not_accept_caller_supplied_campaign_facts(make_rule,make_trace):
    trace=make_trace(); trace['source']['kind']='campaign_probe'
    assert evaluate(trace,[make_rule()],'recorded')['verdict']=='INCONCLUSIVE'


def test_script_offline_exclusive_output(campaign_folder,tmp_path,capsys):
    from scripts.review_stage43_campaign_oracle import main
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',legacy=0)])
    path=tmp_path/'report.json'
    cmd=['--run-dir',str(folder),'--rules',str(DRAFTS),'--draft-diagnostics','--out',str(path)]
    assert main(cmd)==0
    first=path.read_bytes(); assert main(cmd)==2 and path.read_bytes()==first
    assert 'FULL EXPERIMENT NOT CERTIFIED' in capsys.readouterr().out


def test_explicit_serial_result_without_inferred_method():
    from Oracle.adapters.campaign import application_serial_observations
    raw = (b'I SEC_GATTS_DEMO: Connected, conn_id 0, remote aa:bb:cc:dd:ee:ff\n'
           b'I SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr aa:bb:cc:dd:ee:ff\n'
           b'I SEC_GATTS_DEMO: Pairing successfully, auth_mode ESP_LE_AUTH_REQ_SC_MITM_BOND\n'
           b'I SEC_GATTS_DEMO: Disconnected, remote aa:bb:cc:dd:ee:ff\n')
    r = application_serial_observations(raw, 'aa:bb:cc:dd:ee:ff', starts_on_line=True)
    assert r['connected_reported'] is True and r['disconnected_reported'] is True
    assert r['pairing_result_reported']=='reported_success'
    assert r['auth_mode_reported']=='ESP_LE_AUTH_REQ_SC_MITM_BOND'
    assert 'negotiated_method' not in r
    assert r['source_line_numbers_in_segment']=={'connected':1,'auth_callback':2,'pairing_result':3,'disconnected':4}
    # No complete connection boundary, no explicit result, or ambiguous multiple
    # connection starts must not be upgraded to authentication success.
    for fragment, starts in [(raw,False),(raw.split(b'Pairing successfully')[0],True),(raw+raw,True)]:
        assert application_serial_observations(fragment,'aa:bb:cc:dd:ee:ff',starts_on_line=starts)['pairing_result_reported'] is None


def test_esp_idf_failure_not_smp_reason():
    from Oracle.adapters.campaign import application_serial_observations
    raw = (b'I SEC_GATTS_DEMO: Connected, conn_id 0, remote aa:bb:cc:dd:ee:ff\n'
           b'I SEC_GATTS_DEMO: Authentication complete, addr_type 1, addr aa:bb:cc:dd:ee:ff\n'
           b'I SEC_GATTS_DEMO: Pairing failed, reason 0x51\n')
    r=application_serial_observations(raw,'aa:bb:cc:dd:ee:ff',starts_on_line=True)
    assert r['pairing_result_reported']=='reported_failure' and r['esp_idf_failure_code_reported']==0x51
    assert 'failure_reason' not in r


def test_opt_in_observer_does_not_change_send_receive_or_stop(monkeypatch):
    from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import observe_after_one_send
    class Decoded(PacketFixture):
        access_addr = AA
        def haslayer(self, layer): return layer in ('SM_Hdr','SM_Failed')
        def getfieldval(self, field): return 6 if field == 'reason' else 5
    def run(enabled):
        if enabled: monkeypatch.setenv('BSFUZZ_ORACLE_RX_CAPTURE','1')
        else: monkeypatch.delenv('BSFUZZ_ORACLE_RX_CAPTURE', raising=False)
        driver=DriverFixture(); driver.calls=0
        def read():
            driver.calls+=1
            return frame(b'\x05\x06')
        driver.raw_receive=read
        tick=[0.0]
        def clock():
            tick[0]+=0.01
            return tick[0]
        sul=SimpleNamespace(driver=driver,packet_construction=pc())
        out=observe_after_one_send(sul,timeout_seconds=1,monotonic=clock,decode=lambda _:Decoded(5))
        return out,driver.calls
    old, n1=run(False); new,n2=run(True)
    capture=new.pop('oracle_rx_v1')
    assert old==new and n1==n2==1
    assert capture['capture_errors']==0 and len(capture['records'])==1
    assert parse_record(capture['records'][0])['fields']=={'reason':6}


def test_opt_in_capture_failure_reported_not_hidden(monkeypatch):
    from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import observe_after_one_send
    from BSFuzz.srcs.Oracle.adapters import campaign_wire
    def error(*args): raise ValueError('fixture error')
    monkeypatch.setattr(campaign_wire,'record_rx',error)
    monkeypatch.setenv('BSFUZZ_ORACLE_RX_CAPTURE','1')
    class Decoded(PacketFixture):
        access_addr=AA
        def haslayer(self,layer): return layer in ('SM_Hdr','SM_Failed')
        def getfieldval(self,field): return 6
    driver=DriverFixture();driver.raw_receive=lambda:frame(b'\x05\x06')
    tick=[0.0]
    def clock(): tick[0]+=.01;return tick[0]
    r=observe_after_one_send(SimpleNamespace(driver=driver,packet_construction=pc()),
                            timeout_seconds=1,monotonic=clock,decode=lambda _:Decoded(5))
    assert r['outcome']=='peer_pairing_failed_observed'
    assert r['oracle_rx_v1']=={'records':[],'capture_errors':1}
