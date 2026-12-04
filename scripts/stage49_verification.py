#!/usr/bin/env python3
"""Bounded, owned-ESP32 development verification. No accuracy labels or scores.

Plan offline; capture hardware using existing executors; prepare a shared
inventory; run the actual paired validator with transport telemetry; audit
observations without upgrading missing evidence into a pass. Outputs are private
and outside Git. The original validator, prompts and approved rules are unchanged.
"""
import argparse
from collections import Counter
import hashlib
import json
import logging
import math
import os
import subprocess
import time
from pathlib import Path
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'srcs'),str(ROOT/'scripts'),str(ROOT/'libs'),str(ROOT/'libs/boofuzz')]
from Comparison.inputs import (frozen_rules,load_cases,load_json,read_rows,write_json,write_rows,
                               file_hash,require,digest)
from Comparison.runner import prepare,execute,make_output
from Comparison.pilot_usage import TransportAudit,summarize
from BSFuzz.srcs.Bug_Verification import Validation

FIELD=ROOT/'result/log_file/Esp32/answer_result1_converted.json'
STATE=ROOT/'result/log_file/Esp32/answer_result2.json'
XML_SHA='265f0f877d097d201ac509364eae55349a1f2635085abdb2c77b452936639d11'
SEED=72311  # pilot identifier; this is a fixed diagnostic selection, not a random experiment


def select_cases(plan_dir):
    from scripts.stage339_experiment_planner import planned_catalog
    from scripts.run_stage338_integrated import original_fields, preflight_manifest
    from scripts.audit_stage337_eligibility import audit
    _,_,_,fields,states=planned_catalog(plan_dir)
    _,original=original_fields()
    def field(target,round_num=None):
        for c in fields:
            if c['target']!=target or c.get('round_1_based')!=round_num:
                continue
            from scripts.run_stage338_integrated import TARGETS
            key=TARGETS[target][0]
            value=original[key][c['seed_index_1_based']-1]
            _,missing=Validation.get_reference_rule({'mutation':','.join(value)},'field',str(FIELD),str(STATE))
            if not missing:
                return dict(c),value
        raise ValueError('No eligible original field with baseline reference: '+target)
    request,jw_field=field('request_key_size')
    late,_=field('random',20)
    dhkey,_=field('dhkey_check')
    available={c['state_seed_index_1_based'] for c in states}
    for row in audit(plan_dir)['individual_seeds']:
        if (row['state_seed_index_1_based'] not in available or
                'smp_pairing_request_pkt' not in row['original_tokens'] or
                'll_terminate_ind_pkt' in row['original_tokens']):
            continue
        original_state=row['original_seed']
        # Only the already reviewed fresh-link early subset, with a usable
        # original LLM reference; no rewriting the state sequence.
        _,missing=Validation.get_reference_rule({'mutation':original_state['packet_name']},'state',str(FIELD),str(STATE))
        if not missing:
            state={'kind':'original_state_early','state_seed_index_1_based':row['state_seed_index_1_based']}
            break
    else:
        raise ValueError('No reviewed early state seed with original baseline reference')
    manifest={'schema_version':2,'cases':[request,late,dhkey,state]}
    checked=preflight_manifest(manifest,plan_dir)
    require(len(checked)==4,'unexpected Passkey preflight count')
    return manifest,{jw_field[0]:[jw_field]},[original_state],{'field':request,'state':state}


def plan(out):
    from scripts.plan_stage33_mutations import run
    frozen_rules()
    make_output(out)
    raw=(ROOT/'data/sem_seed/merged_augmented.xml').read_bytes().replace(b'\r\n',b'\n')
    require(hashlib.sha256(raw).hexdigest()==XML_SHA,'reviewed augmented XML hash mismatch')
    xml=out/'reviewed.xml'
    xml.write_bytes(raw)
    os.environ.update(BSFUZZ_XML_PATH=str(xml),BSFUZZ_XML_SHA256=XML_SHA)
    run(out=out/'plan',xml_override=xml)
    manifest,fields,states,selection=select_cases(out/'plan')
    for name,value in [('passkey_manifest.json',manifest),('jw_fields.json',fields),('jw_states.json',states)]:
        write_json(out/name,value)
    write_json(out/'selection.json',{'kind':'fixed_development_diagnostic_not_final_seed_schedule',
        'seed_identifier':SEED,'jw_selection':selection,'pk_count':4,'jw_count':2,
        'files':{name:file_hash(out/name) for name in ('passkey_manifest.json','jw_fields.json','jw_states.json','reviewed.xml')},
        'accuracy_computed':False,'hardware_run':False})
    print('PLAN PASS: 4 Passkey + 2 legacy SC cases; exact original seeds; no BLE/API')


def verify_plan(work):
    sel=load_json(work/'selection.json')
    require(sel['kind']=='fixed_development_diagnostic_not_final_seed_schedule','wrong pilot plan')
    require(all(file_hash(work/name)==value for name,value in sel['files'].items()),'pilot plan file changed')
    os.environ.update(BSFUZZ_XML_PATH=str(work/'reviewed.xml'),BSFUZZ_XML_SHA256=XML_SHA)
    manifest,fields,states,selection=select_cases(work/'plan')
    require(manifest==load_json(work/'passkey_manifest.json') and fields==load_json(work/'jw_fields.json') and
            states==load_json(work/'jw_states.json') and selection==sel['jw_selection'],'original pilot seed selection changed')
    return sel


def read_delta(path,offset):
    size=path.stat().st_size
    require(0<=offset<=size and size-offset<=2_000_000,'serial log truncated or oversized')
    with path.open('rb') as f:
        f.seek(offset)
        data=f.read(size-offset)
    require(len(data)==size-offset,'serial log changed during read')
    return data


def correlate_serial(raw,central):
    from scripts.run_stage338_integrated import parse_esp32_event_line,IntegrationError
    from scripts.stage339_esp32_evidence import _ORDER
    require(isinstance(central,str) and len(central)==17,'missing central identity')
    found=[]
    for line in raw.decode('utf-8',errors='replace').splitlines():
        try: event=parse_esp32_event_line(line)
        except IntegrationError: continue
        if event['device_observed_central_address']==central.lower(): found.append(event)
    return min(found,key=lambda e:_ORDER.get(e['event_kind'],99)) if found else None


def verify_jw_receipt(work):
    from scripts.review_stage3310_justworks_trace import review
    out=work/'jw'; receipt=load_json(out/'completed.json'); started=load_json(out/'started.json')
    require(receipt['records']==2 and receipt['records_sha256']==file_hash(out/'records.jsonl') and
            receipt['source_selection_sha256']==file_hash(work/'selection.json') and
            started['selection_sha256']==receipt['source_selection_sha256'] and
            receipt['reference_review_sha256']==file_hash(out/'reference_review.json') and
            receipt['serial_delta_sha256']==file_hash(out/'esp32_delta.log'),'JW receipt mismatch')
    require(review(out/'reference_host.log',out/'reference_esp32.log','c2:91:7b:34:8a:15')==load_json(out/'reference_review.json'),
            'JW reference evidence changed')
    raw=(out/'esp32_delta.log').read_bytes(); offset=started['serial_offset']; previous=offset
    require(len(raw)==receipt['serial_delta_bytes'] and len(receipt['case_observations'])==2,'JW observation count mismatch')
    for i,x in enumerate(receipt['case_observations'],1):
        begin,end=x['serial_start'],x['serial_end']
        require(x['case_number']==i and previous<=begin<=end<=offset+len(raw),'invalid JW case boundary')
        portion=raw[begin-offset:end-offset]
        require(hashlib.sha256(portion).hexdigest()==x['slice_sha256'],'JW serial slice changed')
        event=correlate_serial(portion,x['central'])
        require(x['event_kind']==(event['event_kind'] if event else None) and
            x['identity_correlated']==bool(event and event['event_kind']!='controller_cleanup_only'),'JW identity evidence mismatch')
        previous=end
    return receipt


def run_jw(work, serial_path, ack):
    """Use the inherited SC loop on two preflighted original seeds, not a new stack.

    Legacy SC traces still lack the Passkey timeline adapter; configured mode
    is not actual negotiated mode. No model is needed to execute existing seeds.
    """
    require(ack,'explicit owned DUT and Just Works firmware confirmation required')
    verify_plan(work)
    require(serial_path.is_file(),'ESP32 serial file missing')
    os.environ.update(BSFUZZ_PAIRING_TYPE='sc',BSFUZZ_PACKET_LAYER='1',BSFUZZ_AUTO_DISCOVER='1',
                      BSFUZZ_TARGET_NAME='ESP_BLE_SECURITY')
    # The inherited SC path uses the original LL setup layer. Do not opt in to
    # the Passkey-only timeline/fixture when testing this legacy path.
    for key in ('BSFUZZ_ORACLE_TIMELINE_CAPTURE','BSFUZZ_STAGE339_UNATTENDED',
                'BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED','BSFUZZ_STAGE339_FIXED_PASSKEY'):
        os.environ.pop(key,None)
    from scripts.stage339_esp32_evidence import beginning
    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
    from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
    from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target
    from BSFuzz.srcs.Test_Seq_Generation.SemFuzz import Fuzz_Session
    from BSFuzz.srcs.Log_Config.logger_config import configure_logger
    output=work/'jw'
    make_output(output)
    device=config.device
    require(device['pairing_type']=='sc' and device['packet_layer']==1,'legacy SC configuration mismatch')
    configure_logger('stage49_jw',str(output/'host.log'),logging.INFO)
    # The strict existing Just Works reference is separate from the two
    # mutations. Capture only freshly appended serial bytes.
    before_reference=beginning(serial_path)
    with (output/'reference_host.log').open('xb') as log:
        completed=subprocess.run([sys.executable,str(ROOT/'ble_secure_connections_pairing_test.py')],
            cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=180)
    require(completed.returncode==0,'Just Works reference process failed')
    reference_delta=read_delta(serial_path,before_reference)
    (output/'reference_esp32.log').write_bytes(reference_delta)
    from scripts.review_stage3310_justworks_trace import review
    ref=review(output/'reference_host.log',output/'reference_esp32.log','c2:91:7b:34:8a:15')
    write_json(output/'reference_review.json',ref)
    print('JW REFERENCE PASS: strict host checkpoints and matching ESP32 authentication event',flush=True)
    before=beginning(serial_path)
    write_json(output/'started.json',{'serial_path':str(serial_path),'serial_offset':before,
        'configured_mode':'sc','packet_layer':1,'selection_sha256':file_hash(work/'selection.json'),
        'negotiated_method':'NOT_ESTABLISHED','expected_records':2})
    driver=NRF52Dongle(port_name=device['port_name'],logs_pcap=False)
    try:
        def refresh(address,rat):
            return discover_target(driver,target_name='ESP_BLE_SECURITY',previous_address=address,
                previous_rat=rat,iat=device['iat'],service_uuid=device['target_service_uuid16'],timeout=device['discovery_timeout'])
        address,rat=refresh(device['advertiser_address'],device['rat'])
        sul=Bluetooth_SUL(driver,address,device['iat'],rat,device['role'],device['rx_len'],device['tx_len'],
            'stage49_jw',None,'ll_pkts',device['config_file'],
            return_handle_layer=['ll_pkts','smp_pkts'],send_handle_layer=['ll_pkts','smp_pkts'],
            passkey_entry=False,auto_discover_fn=refresh,refresh_interval=device['refresh_interval'])
        # Same legacy execution method with an explicit subset of original seeds.
        # config_file=None avoids initializing the unused Grok generation model.
        session=Fuzz_Session(sul=sul,logger_handle='stage49_jw',config_file=None,
            block_packet=config.fuzz['block_packet'],block_packet_truncated=config.fuzz['block_packet_truncated'],
            block_packet_add=config.fuzz['block_packet_add'],output_file_path=str(output/'records.jsonl'),
            pairing_type='sc',resume_from=1)
        session.field_semseed_file_path=str(work/'jw_fields.json')
        session.state_semseed_file_path=str(work/'jw_states.json')
        session.semfuzz_xml_path=str(work/'reviewed.xml')
        # Observe the inherited pre/post boundaries, without changing sends.
        # An application connection event establishes identity only.
        original_pre,original_post=session.pre,session.post
        observations=[]
        active={}
        def observed_pre(path):
            require(not active,'unexpected nested legacy case')
            active['offset']=beginning(serial_path)
            active['start_ns']=time.monotonic_ns()
            response=original_pre(path)
            active['central']=sul.master_address
            return response
        def observed_post():
            original_post()
            require('central' in active,'missing legacy case boundary')
            raw=read_delta(serial_path,active['offset'])
            event=correlate_serial(raw,active['central'])
            observations.append({'case_number':len(observations)+1,
                'elapsed_ns':time.monotonic_ns()-active['start_ns'],
                'identity_correlated':bool(event and event['event_kind']!='controller_cleanup_only'),
                'event_kind':event['event_kind'] if event else None,
                'serial_start':active['offset'],'serial_end':active['offset']+len(raw),
                'central':active['central'],'slice_sha256':hashlib.sha256(raw).hexdigest()})
            active.clear()
        session.pre,session.post=observed_pre,observed_post
        session.fuzz()
    finally:
        driver.close()
        driver.serial.close()
    rows=read_rows(output/'records.jsonl')
    require(len(rows)==2 and [Validation.classify_record(r) for _,r in rows]==['field','state'],
            'legacy smoke did not record one field and one state case')
    expected_field=next(iter(load_json(work/'jw_fields.json').values()))[0]
    expected_state=load_json(work/'jw_states.json')[0]
    require(rows[0][1]['mutation']==','.join(expected_field) and rows[1][1]['mutation']==expected_state['packet_name'] and
        rows[1][1]['base_path']==','.join('('+t.replace('smp_','')+')' for t in expected_state['path'].split(',')),
        'legacy recorded mutations differ from original selection')
    require(len(observations)==2 and not active,'legacy case boundaries not accounted')
    serial_delta=read_delta(serial_path,before)
    (output/'esp32_delta.log').write_bytes(serial_delta)
    write_json(output/'completed.json',{'records':2,'records_sha256':file_hash(output/'records.jsonl'),
        'serial_delta_bytes':len(serial_delta),'serial_delta_sha256':file_hash(output/'esp32_delta.log'),
        'negotiated_method':'NOT_ESTABLISHED','hardware_attestation':'operator_owned_lab_only',
        'source_selection_sha256':file_hash(work/'selection.json'),
        'reference_review_sha256':file_hash(output/'reference_review.json'),'case_observations':observations})
    print('JW LEGACY SMOKE RECORDED: 2 cases; no complete history or negotiated method claim')


def make_inventory(work, campaign):
    from Oracle.adapters.campaign import read_campaign
    verify_plan(work)
    report=read_campaign(campaign)
    selected=[r['selected_case'] for r in report['cases']]
    require(selected==load_json(work/'passkey_manifest.json')['cases'],'Passkey campaign is not this fixed pilot manifest')
    jw=work/'jw/records.jsonl'
    verify_jw_receipt(work)
    cfg=work/'sources.json'
    write_json(cfg,{'format':'paired-sources-1','sources':[
        {'kind':'semfuzz','path':str(jw),'pairing':'just_works','configuration':'just_works','seed':SEED,'run_id':'jw-pilot','partition':'development'},
        {'kind':'campaign','path':str(campaign),'pairing':'passkey_entry','configuration':'passkey_entry','seed':SEED,'run_id':'pk-pilot','partition':'development'}]})
    rows=prepare(cfg,FIELD,STATE,work/'inventory')
    write_rows(work/'inventory'/'input_views.jsonl',[{'case_id':c['info']['case_id'],
        'trace_sha256':c['info']['trace_sha256'],'oracle_trace':c['trace'],'original_llm_view':c['llm_record']} for c in load_cases(cfg)])
    print('INVENTORY PASS:',len(rows),'accounted cases; scope_template remains pending; no ground truth')
    return rows


def evidence(case,row):
    from Oracle.adapters.campaign_timeline import exchanges
    from Oracle.adapters.campaign_wire import parse_record
    from Oracle.adapters.campaign_validation import _host_attribution
    from Oracle.adapters.campaign_timeline_eval import contexts
    trace=case['trace']
    info=case['info']
    result={'case_id':info['case_id'],'pairing':info['pairing'],'branch':info['branch'],
            'projected':trace is not None,'status':info['status'],'reference_status':row['reference_status'],
            'projection_losses':info['projection_losses'],'scope':row['scope']['decision'],
            'evidence_class':row['scope']['evidence_class'],'llm_status':row['llm']['raw'].get('status'),
            'llm_verdict':row['llm']['verdict'],'guarded_verdict':row['llm']['guarded_verdict'],
            'incomplete_empty_observation':row['llm']['incomplete_empty_observation'],
            'oracle_target_verdict':row['oracle']['verdict'],'host_attribution':False,
            'rx_records':0,'observed_response_fields':0,'observed_failure_reasons':0,'capture_errors':0,
            'timed_rx_records':0,'timeline_events':0,'tx_echoes':0,'acknowledged_exchanges':0,
            'verified_rounds':0,'target_boundary_present':False,'complete_windows':0,
            'reported_negotiated_method':None,'validated_passkey_context':False,'host_checkpoints':{},
            'definitive_case_rule_ids':[r['rule_id'] for r in row['oracle']['raw'].get('rule_results',[]) if r['verdict'] in ('PASS','FAIL')],
            'prefix_diagnostic_rule_ids':[r['rule_id'] for r in row['oracle']['raw'].get('reference_prefix_rule_results',[])]}
    if trace is None:
        return result
    result['complete_windows']=sum(s['observation_complete'] for s in trace['steps'])
    for step in trace['steps']:
        cap=step.get('observation',{}).get('oracle_rx_v1')
        if cap is None:
            for detail in step.get('received_details',[]):
                result['observed_response_fields']+=len(detail['fields'])
                result['observed_failure_reasons']+=int(detail['packet']=='pairing_failed_pkt' and 'reason' in detail['fields'])
        if cap:
            result['capture_errors']+=cap['capture_errors']
            for record in cap['records']:
                parsed=parse_record(record)
                result['rx_records']+=1
                result['timed_rx_records']+=int(type(record.get('elapsed_ns')) is int)
                result['observed_response_fields']+=len(parsed['fields'])
                result['observed_failure_reasons']+=int(parsed['command']=='pairing_failed' and 'reason' in parsed['fields'])
    meta=trace['metadata']
    result['reported_negotiated_method']=meta.get('negotiated_pairing_method')
    result['host_checkpoints']=meta.get('host_checkpoints',{})
    if info['source_kind']=='campaign':
        result['host_attribution']=_host_attribution(case['campaign_report'],trace)
        journal=meta.get('oracle_timeline_v1')
        if journal:
            pairs,rounds,target=exchanges(journal)
            # The raw timeline counts are diagnostic. Only a context which
            # survives all the adapter's target hash, prefix and round checks
            # establishes observed Passkey behavior.
            result['validated_passkey_context']=bool(result['host_attribution'] and contexts(trace,22))
            result.update(timeline_events=len(journal['events']),tx_echoes=sum(e['direction']=='tx_echo' for e in journal['events']),
                acknowledged_exchanges=len(pairs),verified_rounds=len(rounds),target_boundary_present=target is not None,
                capture_errors=result['capture_errors']+journal['capture_errors'])
    return result


def load_prices(path):
    if path is None:
        return {},None
    doc=load_json(path)
    require(isinstance(doc.get('source'),str) and doc['source'].strip() and isinstance(doc.get('date'),str) and doc['date'].strip(),
            'price file needs source and date')
    prices=doc['models']
    require(isinstance(prices,dict) and all(isinstance(k,str) and set(v)=={'input','output'} and
        all(type(x) in (int,float) and math.isfinite(x) and x>=0 for x in v.values()) for k,v in prices.items()),'invalid price table')
    return prices,{'source':doc['source'],'date':doc['date'],'sha256':file_hash(path),'basis':'uncached standard token rates, estimate only'}


def run_pilot(work, max_requests, prices_path=None, scopes=None, live=False):
    cfg=work/'sources.json'
    cases=load_cases(cfg)
    require(len(cases)==6 and all(c['info']['partition']=='development' and not c['info']['synthetic'] for c in cases),
            'pilot requires six recorded development cases')
    if (work/'inventory/prepare_summary.json').is_file():
        prepared=load_json(work/'inventory/prepare_summary.json')
        require(prepared['inputs_sha256']==digest([c['info'] for c in cases]),'prepared input identities changed')
        require(prepared['reference_files']=={'field':file_hash(FIELD),'state':file_hash(STATE)},'baseline reference files changed')
    if (work/'jw/completed.json').is_file(): verify_jw_receipt(work)
    prices,price_meta=load_prices(prices_path)
    require(not live or os.getenv('OPENAI_API_KEY'),'OPENAI_API_KEY missing')
    audit=TransportAudit(max_requests)
    original=Validation.evaluate_one
    usage_rows=[]
    def measured(*args,**kwargs):
        begin=len(audit.events);blocked=audit.blocked
        raw=original(*args,**kwargs)
        requests=audit.events[begin:]
        summary=summarize(requests,prices)
        summary['blocked_requests']=audit.blocked-blocked
        callback=raw.get('usage') or {}
        gen=[e for e in requests if e['kind']=='generation']
        generation=summarize(gen)
        comparable=bool(gen) and generation['all_observed_responses_reported_usage']
        summary['callback_generation_tokens_match']=(callback.get('total_tokens')==generation['reported_total_tokens'] if comparable and type(callback.get('total_tokens')) is int else None)
        summary['callback_generation_requests_match']=(callback.get('successful_requests')==len(gen) if comparable and type(callback.get('successful_requests')) is int else None)
        raw['pilot_transport_usage']=summary
        usage_rows.append({'test_id':raw.get('test_id'),'transport':summary,'events':requests})
        return raw
    out=work/('live' if live else 'oracle_only')
    if live:
        # Only the outside wrapper is patched for this invocation. The original
        # function is called exactly once per invocation with its original args.
        with audit.observe(), patch.object(Validation,'evaluate_one',measured):
            rows=execute(cfg,FIELD,STATE,out,mode='live',limit=6,scopes_path=scopes)
    else:
        rows=execute(cfg,FIELD,STATE,out,mode='oracle_only',scopes_path=scopes)
    write_rows(out/'transport_usage.jsonl',usage_rows)
    summary=summarize(audit.events,prices)
    summary.update(blocked_requests=audit.blocked,request_budget=max_requests,price_metadata=price_meta)
    write_json(out/'transport_summary.json',summary)
    results=[evidence(case,row) for case,row in zip(cases,rows)]
    write_rows(out/'evidence_audit.jsonl',results)
    pk=[r for r in results if r['pairing']=='passkey_entry']
    summary={'mode':'live' if live else 'oracle_only','cases':len(results),'accuracy_computed':False,
        'hardware_evidence_rechecked':sum(r['host_attribution'] for r in pk),
        'projected_by_group':{m+'/'+b:sum(r['projected'] and r['pairing']==m and r['branch']==b for r in results) for m in ('just_works','passkey_entry') for b in ('field','state')},
        'rx_records':sum(r['rx_records'] for r in pk),'observed_fields':sum(r['observed_response_fields'] for r in results),
        'failure_reasons_observed':sum(r['observed_failure_reasons'] for r in results),
        'timed_rx_records':sum(r['timed_rx_records'] for r in pk),'capture_errors':sum(r['capture_errors'] for r in results),
        'timeline_cases':sum(r['timeline_events']>0 for r in pk),'tx_echoes':sum(r['tx_echoes'] for r in pk),
        'acknowledged_exchanges':sum(r['acknowledged_exchanges'] for r in pk),
        'max_journal_verified_round_markers':max((r['verified_rounds'] for r in pk),default=0),
        'validated_passkey_context_cases':sum(r['validated_passkey_context'] for r in pk),
        'complete_windows':sum(r['complete_windows'] for r in results),
        'llm_statuses':dict(Counter(r['llm_status'] for r in results)),
        'real_parsed_llm_by_group':{m+'/'+b:sum(r['llm_status']=='parsed' and r['pairing']==m and r['branch']==b for r in results) for m in ('just_works','passkey_entry') for b in ('field','state')},
        'empty_cases':sum(r['incomplete_empty_observation'] for r in results),
        'empty_definitive_native_guarded':sum(r['incomplete_empty_observation'] and r['llm_verdict'] in ('PASS','FAIL') and r['guarded_verdict']=='INCONCLUSIVE' for r in results),
        'common_reviewed_scopes':sum(r['scope']=='include' and r['evidence_class']=='common_reviewed' for r in results),
        'cases_with_any_definitive_case_rule':sum(bool(r['definitive_case_rule_ids']) for r in results),
        'definitive_target_verdicts':sum(r['oracle_target_verdict'] in ('PASS','FAIL') for r in results),
        'target_objectives_reviewed':sum(r['scope']=='include' for r in results),
        'paired_validation_accuracy_ready':False,
        'limitations':['Legacy SC evidence is not equivalent to the Passkey timeline adapter.',
                       'Configuration does not establish actual negotiated pairing; no complete air history is claimed.',
                       'Any-rule coverage is not objective-specific coverage or accuracy.',
                       'Free-text LLM judgments and common evidence require independent scope review.',
                       'Observed transport usage is not provider billing reconciliation.']}
    jw_receipt=work/'jw/completed.json'
    if jw_receipt.is_file():
        receipt=verify_jw_receipt(work)
        summary['jw_reference_reviewed']=True
        summary['jw_legacy_identity_correlated_cases']=sum(x['identity_correlated'] for x in receipt['case_observations'])
    else:
        summary['jw_reference_reviewed']=False
        summary['jw_legacy_identity_correlated_cases']=None
    write_json(out/'pilot_summary.json',summary)
    print(json.dumps(summary,indent=2)); print('PILOT ACCOUNTED; inspect evidence and transport reports; NOT a readiness certification')
    return summary


def main(argv=None):
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    a=sub.add_parser('plan');a.add_argument('--work',required=True,type=Path)
    a=sub.add_parser('jw');a.add_argument('--work',required=True,type=Path);a.add_argument('--serial',required=True,type=Path);a.add_argument('--ack-owned-jw-firmware',action='store_true')
    a=sub.add_parser('inventory');a.add_argument('--work',required=True,type=Path);a.add_argument('--campaign',required=True,type=Path)
    a=sub.add_parser('pilot');a.add_argument('--work',required=True,type=Path);a.add_argument('--max-api-requests',type=int,default=40);a.add_argument('--prices',type=Path,default=ROOT/'config/stage49_pilot_prices.json');a.add_argument('--scopes',type=Path);a.add_argument('--live',action='store_true')
    args=p.parse_args(argv);work=args.work.expanduser().resolve()
    try:
        require(work!=ROOT and ROOT not in work.parents,'work must be outside repository')
        if args.cmd=='plan':plan(work)
        elif args.cmd=='jw':run_jw(work,args.serial.expanduser().resolve(),args.ack_owned_jw_firmware)
        elif args.cmd=='inventory':make_inventory(work,args.campaign.expanduser().resolve())
        else:
            verify_plan(work)
            verify_jw_receipt(work)
            require((work/'inventory/prepare_summary.json').is_file(),'prepare inventory before pilot')
            run_pilot(work,args.max_api_requests,args.prices,args.scopes,args.live)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.TimeoutExpired) as exc:
        print('STOP:',str(exc),file=sys.stderr);return 2
    return 0


if __name__=='__main__':raise SystemExit(main())
