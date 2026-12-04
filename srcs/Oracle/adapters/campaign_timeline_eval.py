"""Exact, opt-in Stage 4.7 contracts. No rule changes or new approval.

All results are conditional on host/dongle attribution, not independent RF.
Only positive, acknowledged exchanges are evaluated; missing history is never
classified as a violated ordering or a completed round. Reference-prefix
results are separated from mutation-target results, to prevent counting a
successful prerequisite as evidence that a mutated test passed.
"""
from copy import deepcopy
from .campaign_timeline import exchanges, scoped_sequences, LOGICAL, TIMELINE_RULES
from ..schema import TRACE_FORMAT, validate_trace
from ..expr import Context
from ..evaluator import _rule_result


def contexts(trace, number):
    """Produce exact evidence contexts plus explicit target/prefix classification."""
    meta=trace['metadata']; data=meta.get('oracle_timeline_v1')
    if not data:
        return []
    # Cross-check the journal link against any existing packet captures. This
    # also prevents combining a prefix from one link with a mutation on another.
    aa=data['active_access_address']
    prefix_exchange=meta.get('oracle_prefix_exchange_v1')
    if prefix_exchange and prefix_exchange['response']['active_access_address']!=aa:
        return []
    for step in trace['steps']:
        for record in step['observation'].get('oracle_rx_v1',{}).get('records',[]):
            if record['active_access_address']!=aa:
                return []
    pairs,verified,target=exchanges(data)
    if target is None:
        return []
    expected_hashes=meta.get('oracle_timeline_target_hashes',[])
    actual_hashes=[e['value']['frame_sha256'] for e in data['events'][target+1:] if e['direction']=='host_send']
    if (not expected_hashes or len(actual_hashes)<len(expected_hashes) or
            actual_hashes[:len(expected_hashes)]!=expected_hashes):
        return []
    # Any extra host transmission is allowed only for the existing, recorded
    # one-original-Random continuation, not a guessed suffix.
    if len(actual_hashes)!=len(expected_hashes):
        if not (trace['mutation']['kind']=='field' and trace['mutation']['packet']=='pairing_confirm_pkt' and
                len(trace['steps'])==2 and trace['steps'][1]['sent']=='pairing_random_pkt' and
                len(actual_hashes)==2):
            return []
    if prefix_exchange and pairs and pairs[0]['code']==1:
        first=pairs[0]
        if (data['events'][first['host_i']]['value']['frame_sha256']!=prefix_exchange['serialized_sha256'] or
                first['rx']['frame_sha256']!=prefix_exchange['response']['frame_sha256']):
            return []
    # If the existing per-step capture also recorded the matching PDU, its
    # frame hash must agree with the journal. Do not merge inconsistent sources.
    sends=[i for i,e in enumerate(data['events']) if i>target and e['direction']=='host_send']
    for pair in pairs:
        if pair['host_i']<=target: continue
        index=sends.index(pair['host_i'])
        if index>=len(trace['steps']): return []
        tokens={1:'pairing_request_pkt', **LOGICAL}
        if trace['steps'][index]['sent']!=tokens[pair['code']]: return []
        capture=trace['steps'][index]['observation'].get('oracle_rx_v1')
        if capture is not None:
            if capture['capture_errors']: return []
            candidates=[r for r in capture['records'] if r['code']==pair['rx']['code']]
            if not any(r['frame_sha256']==pair['rx']['frame_sha256'] for r in candidates):
                return []
    prefix,markers=scoped_sequences(pairs,verified)
    # A verified marker must agree with the already validated strict-prefix
    # checkpoint, and all such markers must precede the target send. A partial
    # or contradictory marker history cannot establish negotiated Passkey.
    count=meta.get('host_checkpoints',{}).get('prefix_verified_rounds_reported')
    if type(count) is not int or len(markers)!=count or any(m['marker_i']>=target for m in markers):
        markers=[]
    # The strict runtime report must identify each pre-target exchange as an
    # actual successful receive, not simply a planned canonical token.
    names={1:('pairing_request_pkt','SM_Pairing_Response'),12:('pairing_public_key_pkt','SM_Public_Key'),
           3:('pairing_confirm_pkt','SM_Confirm'),4:('pairing_random_pkt','SM_Random'),13:('pairing_dhkey_check_pkt','SM_DHKey_Check')}
    diagnostics=meta.get('host_checkpoints',{}).get('prefix_receive_diagnostics') or []
    before=[p for p in prefix if p['host_i']<target]
    if len(diagnostics)!=len(before) or any(
            (d.get('step'),d.get('expected'))!=names[p['code']] or d.get('outcome')!='expected_received' or
            d.get('observed_layers',{}).get(names[p['code']][1])!=1
            for d,p in zip(diagnostics,before)):
        markers=[]
    ref=lambda index: {'artifact_sha256':meta['probe_sha256'], 'location':'/oracle_timeline_v1/events/%d'%index}
    def base():
        return {'trace_format':TRACE_FORMAT,'source':deepcopy(trace['source']),
                'metadata':{},'mutation':None,'steps':[]}
    def is_target(pair):
        return pair['host_i']>target
    out=[]
    # Feature exchange ordering is independently useful even without Passkey
    # verification. Receipt is supported by echo and NESN, not planned tokens.
    if number==21:
        if pairs and pairs[0]['code']==1:
            p=pairs[0]
            values={'scope':('feature_exchange',p['rx_i']),'role':('responder',p['rx_i']),
                    'response_seen':(True,p['rx_i']),'event_first':(p['tx_i'],p['tx_i']),
                    'event_second':(p['rx_i'],p['rx_i'])}
            t=base(); t['scoped_facts']={'occurrence_id':meta['probe_sha256']+':feature-order',
                'facts':{k:{'value':v,'ref':ref(i)} for k,(v,i) in values.items()}}
            out.append((t,p['rx_i'],is_target(p)))
        return out
    # Do not infer actual association from feature flags or planned mode. The
    # original strict host independently checks f4 on the observed response;
    # a positively verified, distinct round establishes Passkey context only.
    if not markers or len(prefix)<4:
        return []
    context_index=markers[0]['marker_i']
    feature=prefix[0]
    if number==22:
        req=bytes.fromhex(feature['tx']['safe_body'])[5:]
        rsp=bytes.fromhex(feature['rx']['safe_body'])[5:]
        values={'scope':('feature_exchange',feature['rx_i']),'role':('responder',feature['rx_i']),
                'request_auth':(req[2],feature['tx_i']),'response_auth':(rsp[2],feature['rx_i']),
                'request_oob':(req[1],feature['tx_i']),'response_oob':(rsp[1],feature['rx_i']),
                'pairing_continued':(True,markers[0]['pair']['rx_i']),
                'method':('sc_passkey',context_index)}
        t=base();t['scoped_facts']={'occurrence_id':meta['probe_sha256']+':association-observed',
            'facts':{k:{'value':v,'ref':ref(i)} for k,(v,i) in values.items()}}
        # This grades the feature exchange, not an unrelated later mutation.
        out.append((t,context_index,is_target(feature)))
        return out
    events=[]
    markers_by_rx={m['pair']['rx_i']:m for m in markers}
    def add(kind,direction,rnd,i):
        events.append({'id':'timeline:%d'%i,'kind':kind,'direction':direction,'round':rnd,'ref':ref(i)})
    for pos,p in enumerate(prefix):
        code=p['code']
        if code not in LOGICAL: continue
        rnd=((pos-2)//2+1) if code in (3,4) else None
        add(LOGICAL[code],'initiator_to_responder',rnd,p['tx_i'])
        add(LOGICAL[code],'responder_to_initiator',rnd,p['rx_i'])
        if p['rx_i'] in markers_by_rx:
            m=markers_by_rx[p['rx_i']]
            add('round_complete','checkpoint',rnd,m['marker_i'])
        # Use the already observed DUT DHKey Check as a positive Stage-2
        # checkpoint. Reference the host-send/echo pair via a distinct derived
        # location only for the checkpoint; no new frame is claimed.
        if code==13:
            events.append({'id':'stage2:%d'%p['rx_i'],'kind':'authentication_stage2',
                'direction':'checkpoint','round':None,'ref':{'artifact_sha256':meta['probe_sha256'],
                'location':'/oracle_timeline_v1/events/%d/value/code'%p['rx_i']}})
    selected=[]
    for pos,p in enumerate(prefix):
        code=p['code']; rnd=((pos-2)//2+1) if code in (3,4) else None
        if ((number==4 and code==12) or (number==5 and code==3) or
                (number==6 and code==4) or (number in (7,31) and code==13)):
            selected.append((p,rnd))
    for p,rnd in selected:
        t=base();t['logical_evidence']={'session_id':meta['probe_sha256'],
            'dut_role':'responder','negotiated_method':'sc_passkey','passkey_bits':20,
            'context_ref':ref(context_index),'selected_round':rnd,'events':deepcopy(events),
            'history_complete':False,'history_ref':None}
        out.append((t,p['rx_i'],is_target(p)))
    return out


def evaluate_timeline(report,trace,rule):
    # Local import avoids a circular import at module initialization.
    from .campaign_validation import _host_attribution, CampaignWireContext
    if not _host_attribution(report,trace):
        return [],[]
    number=int(rule['rule_id'][-3:])
    if number not in TIMELINE_RULES:
        return [],[]
    class TimelineFactContext(CampaignWireContext):
        def wire_contract_valid(self):
            facts=self.trace.get('scoped_facts',{}).get('facts',{})
            expected={21:{'scope','role','response_seen','event_first','event_second'},
                      22:{'scope','role','request_auth','response_auth','request_oob','response_oob','pairing_continued','method'}}
            return (self.trace['source']['kind']=='campaign_probe' and
                    set(facts)==expected.get(number,set()))
    targets=[]; references=[]
    for candidate,index,target in contexts(trace,number):
        if validate_trace(candidate):
            continue
        ctx=TimelineFactContext(candidate) if 'scoped_facts' in candidate else Context(candidate)
        result=_rule_result(rule,ctx)
        pairs,_,_=exchanges(trace['metadata']['oracle_timeline_v1'])
        result['link_ack_refs']=[{'artifact_sha256':trace['metadata']['probe_sha256'],
            'location':'/oracle_timeline_v1/events/%d'%p['ack_i']} for p in pairs if p['rx_i']<=index]
        result.update(source_ref={'artifact_sha256':trace['metadata']['probe_sha256'],
            'location':'/oracle_timeline_v1/events/%d'%index},
            attribution='dongle_reported_tx_echo_and_host_rx_not_independent_rf',
            evidence_scope='mutation_target' if target else 'unmutated_reference_prefix',
            full_history_established=False)
        (targets if target else references).append(result)
    return targets,references
