"""Round 2 candidate contracts. These are scoped executable drafts, not approval.

Each row defines independently observed operands, not a pass/fail label. The
examples are constructed fixtures for implementation testing, not ground truth.
Round 1 files remain immutable for auditability.
"""
import copy
import json
from pathlib import Path
from .round1 import read_catalogue, compile_candidate, verify_catalogue
from Oracle.schema import validate_rule

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'rules/round2'
SC = ['sc_just_works','sc_passkey','sc_numeric_comparison','sc_oob']


def F(key): return {'fact':key}
def C(value): return {'const':value}
def M(a,b): return {'min':[F(a),F(b)]}
def B(a,mask): return {'bitand':[F(a),C(mask)]}
def cmp(a,op,b): return {'fact_compare':{'left':a,'op':op,'right':b}}
def eq(a,b): return cmp(F(a),'eq',C(b))
def same(a,b): return cmp(F(a),'eq',F(b))
def AND(*x): return {'all':list(x)}
def OR(*x): return {'any':list(x)}
def NOT(x): return {'not':x}
def isin(a,b): return cmp(F(a),'in',C(b))

# id: (scope, applicability conditions, compliance condition, applicable facts,
#       compliant observed operands, violating observed operands, scope note)
CONTRACTS = {}
def add(n,scope,pre,test,base,good,bad,note):
    CONTRACTS[n] = (scope,pre,test,base,good,bad,note)

role = eq('role','responder')
sc = isin('method',SC)
passkey = eq('method','sc_passkey')
jw = eq('method','sc_just_works')
# A competing failure is excluded independently; terminal outcome must be known.
add(2,'pairing_terminal',[role,cmp(M('request_max','response_max'),'lt',F('dut_min')),eq('other_failure',False)],
    AND(eq('terminal','pairing_failed'),eq('failure_reason',6)),
    dict(role='responder',request_max=7,response_max=16,dut_min=12,other_failure=False),dict(terminal='pairing_failed',failure_reason=6),dict(terminal='pairing_failed',failure_reason=10),
    'Only a resolved terminal occurrence with competing failure causes independently excluded.')
add(3,'feature_exchange',[role,eq('dut_sc',True),eq('peer_sc',True)],sc,dict(role='responder',dut_sc=True,peer_sc=True),dict(method='sc_passkey'),dict(method='legacy'),'Actual selected method, not configured method.')
add(8,'confirm_check',[role,passkey,eq('confirm_matches',False)],isin('terminal',['aborted','pairing_failed']),dict(role='responder',method='sc_passkey',confirm_matches=False),dict(terminal='aborted'),dict(terminal='continued'),'Only independently verified mismatch and resolved outcome in the same round; not arbitrary host mutation.')
add(9,'restart',[eq('prior_pairing_failed',True),eq('new_attempt',True)],eq('phase','feature_exchange'),dict(prior_pairing_failed=True,new_attempt=True),dict(phase='feature_exchange'),dict(phase='authentication1'),'Scope explicitly follows an earlier failed pairing; phase is first phase of later attempt.')
add(10,'encryption_start',[role,eq('encryption_supported',True),eq('after_pause',False),eq('ltk_available',False)],
    AND(eq('error_code',6),OR(eq('ll_action','reject'),AND(eq('ll_action','reject_ext'),eq('reject_opcode',3)))),
    dict(role='responder',encryption_supported=True,after_pause=False,ltk_available=False),dict(ll_action='reject_ext',reject_opcode=3,error_code=6),dict(ll_action='reject_ext',reject_opcode=4,error_code=6),'Resolved encryption-start action; extended rejection must identify LL_ENC_REQ (0x03).')
add(15,'feature_exchange',[role,eq('response_seen',True)],OR(AND(eq('dut_mitm',True),cmp(B('response_auth',4),'eq',C(4))),AND(eq('dut_mitm',False),cmp(B('response_auth',4),'eq',C(0)))),dict(role='responder',response_seen=True,dut_mitm=True),dict(response_auth=12),dict(response_auth=8),'Policy must be observed independently of advertised bit.')
add(16,'feature_exchange',[role,eq('response_seen',True)],OR(AND(eq('dut_sc',True),cmp(B('response_auth',8),'eq',C(8))),AND(eq('dut_sc',False),cmp(B('response_auth',8),'eq',C(0)))),dict(role='responder',response_seen=True,dut_sc=True),dict(response_auth=8),dict(response_auth=0),'SC capability independent of advertisement.')
add(17,'feature_exchange',[role,eq('response_seen',True),eq('dut_oob',True)],eq('response_oob',1),dict(role='responder',response_seen=True,dut_oob=True),dict(response_oob=1),dict(response_oob=0),'Only the mandatory positive direction of the cited clause.')
add(18,'feature_exchange',[role],cmp(F('negotiated_size'),'eq',M('request_max','response_max')),dict(role='responder',request_max=12,response_max=16),dict(negotiated_size=12),dict(negotiated_size=16),'Negotiated size is independently observed; maxima must be valid.')
add(19,'key_use',[cmp(F('negotiated_size'),'lt',C(16))],cmp(F('used_key'),'eq',{'lowbits':[F('generated_key'),F('negotiated_size')]}),dict(negotiated_size=7,generated_key=2**120+42),dict(used_key=42),dict(used_key=43),'Mask original generated key to negotiated low bits. Synthetic key material only.')
add(20,'invalid_command',[eq('invalid_parameters',True),eq('excluded_special_case',True),eq('other_failure',False)],AND(eq('terminal','pairing_failed'),eq('failure_reason',10)),dict(invalid_parameters=True,excluded_special_case=True,other_failure=False),dict(terminal='pairing_failed',failure_reason=10),dict(terminal='pairing_failed',failure_reason=6),'Scope requires actual receipt and independent invalid-parameter classification, excluding specific alternatives and reserved code handling.')
add(21,'feature_exchange',[role,eq('response_seen',True)],cmp(F('event_first'),'lt',F('event_second')),dict(role='responder',response_seen=True,event_first=1),dict(event_second=2),dict(event_second=0),'event_first is actual request receipt, event_second response transmission in same attempt; missing receipt is unknown.')
add(22,'feature_exchange',[role,sc,eq('dut_mitm',False),eq('peer_mitm',False),eq('dut_oob',False),eq('peer_oob',False)],jw,dict(role='responder',dut_mitm=False,peer_mitm=False,dut_oob=False,peer_oob=False),dict(method='sc_just_works'),dict(method='sc_passkey'),'LE SC only; both OOB flags absent; the method is observed independently.')
add(27,'just_works',[jw],AND(eq('numeric_display',False),eq('numeric_computation',False)),dict(method='sc_just_works'),dict(numeric_display=False,numeric_computation=False),dict(numeric_display=True,numeric_computation=True),'Numeric comparison computation/display only, not cryptographic commitment verification.')
add(29,'passkey_round',[role,passkey],same('expected_commitment','observed_commitment'),dict(role='responder',method='sc_passkey',expected_commitment=123),dict(observed_commitment=123),dict(observed_commitment=124),'Expected f4 value independently computed from complete round inputs; this rule compares values, does not implement f4.')
add(30,'stage2',[role,passkey],same('final_nonce_id','stage2_nonce_id'),dict(role='responder',method='sc_passkey',final_nonce_id=20),dict(stage2_nonce_id=20),dict(stage2_nonce_id=19),'Responder nonce identity observed at generation and use; does not assume equality of raw repeated values proves reuse.')
add(32,'dhkey_check',[role,sc,eq('dhkey_matches',False)],isin('terminal',['aborted','pairing_failed']),dict(role='responder',method='sc_passkey',dhkey_matches=False),dict(terminal='aborted'),dict(terminal='continued'),'Observed terminal/progression outcome after independent initiator check failure.')
add(33,'pairing_terminal',[eq('terminal','pairing_failed')],eq('dut_smp_after_failure',False),dict(terminal='pairing_failed'),dict(dut_smp_after_failure=False),dict(dut_smp_after_failure=True),'Complete same-procedure continuation evidence; absence requires complete observation.')
add(35,'timer',[eq('timer_event','security_request')],AND(eq('timer_after_ms',0),eq('timer_running',True)),dict(timer_event='security_request'),dict(timer_after_ms=0,timer_running=True),dict(timer_after_ms=15,timer_running=True),'Internal timer snapshot immediately after reset/restart.')
add(36,'timer',[eq('timer_event','pairing_request')],AND(eq('timer_after_ms',0),eq('timer_running',True)),dict(timer_event='pairing_request'),dict(timer_after_ms=0,timer_running=True),dict(timer_after_ms=20,timer_running=True),'Internal timer snapshot immediately after reset/start.')
add(37,'timer',[eq('timer_event','smp_queued')],eq('timer_after_ms',0),dict(timer_event='smp_queued'),dict(timer_after_ms=0),dict(timer_after_ms=10),'Internal timer snapshot immediately after queue operation, not host time.')
add(38,'timer',[eq('timer_event','pairing_complete')],eq('timer_running',False),dict(timer_event='pairing_complete'),dict(timer_running=False),dict(timer_running=True),'Internal timer snapshot on completion.')
add(39,'timer',[eq('timer_event','timeout'),cmp(F('timer_elapsed_ms'),'ge',C(30000))],AND(isin('terminal',['pairing_failed','aborted']),eq('local_failure_notified',True)),dict(timer_event='timeout',timer_elapsed_ms=30000),dict(terminal='aborted',local_failure_notified=True),dict(terminal='continued',local_failure_notified=False),'Local timer and notification must be instrumented.')
add(40,'timer',[eq('timer_event','timeout'),cmp(F('timer_elapsed_ms'),'ge',C(30000)),eq('same_link',True)],eq('dut_smp_after_timeout',False),dict(timer_event='timeout',timer_elapsed_ms=30000,same_link=True),dict(dut_smp_after_timeout=False),dict(dut_smp_after_timeout=True),'Observed DUT transmission after timeout; false needs complete scoped history.')
add(41,'timer',[eq('timer_event','timeout'),cmp(F('timer_elapsed_ms'),'ge',C(30000)),eq('new_attempt',True)],eq('same_link',False),dict(timer_event='timeout',timer_elapsed_ms=30000,new_attempt=True),dict(same_link=False),dict(same_link=True),'New attempt and physical-link identity independently established.')
add(42,'repeat_attempt',[eq('same_claimant',True)],cmp(F('elapsed_ms'),'ge',F('waiting_ms')),dict(same_claimant=True,waiting_ms=200),dict(elapsed_ms=200),dict(elapsed_ms=199),'Scope is actual next accepted/initiated attempt after failure; waiting interval implementation-specific.')
add(44,'security_request',[role],AND(eq('pairing_active',False),eq('encryption_active',False)),dict(role='responder'),dict(pairing_active=False,encryption_active=False),dict(pairing_active=True,encryption_active=False),'Observed DUT Security Request; activity state at transmission.')
add(45,'security_request',[role,eq('mitm_requested',True)],OR(eq('passkey_capable',True),eq('dut_oob',True)),dict(role='responder',mitm_requested=True),dict(passkey_capable=True,dut_oob=False),dict(passkey_capable=False,dut_oob=False),'Capability is independently established, not inferred from configured association.')
for n,side in [(48,'initiator'),(49,'responder')]:
    a='response_'+side+'_keys'; b='request_'+side+'_keys'
    add(n,'feature_exchange',[role,eq('response_seen',True)],cmp(B(a,15),'subset_bits',B(b,15)),dict(role='responder',response_seen=True,**{b:3}),{a:2},{a:4},'Compare four defined flags only; do not treat RFU bits as defined flags.')
add(50,'key_distribution',[sc],AND(eq('ediv',0),eq('rand',0),eq('sc_master_id_distributed',False)),dict(method='sc_passkey'),dict(ediv=0,rand=0,sc_master_id_distributed=False),dict(ediv=1,rand=0,sc_master_id_distributed=False),'Complete SC key-distribution occurrence; internal EDIV/Rand and observed Master Identification transmission status.')
add(51,'key_distribution',[eq('identity_negotiated',True),eq('distribution_completed',True)],cmp(F('event_first'),'lt',F('event_second')),dict(identity_negotiated=True,distribution_completed=True,event_first=1),dict(event_second=2),dict(event_second=0),'event_first Identity Information, event_second Identity Address Information, same distributing device; missing events unknown.')
add(52,'key_distribution',[eq('signing_negotiated',True),eq('distribution_completed',True)],eq('key_command','signing_information'),dict(signing_negotiated=True,distribution_completed=True),dict(key_command='signing_information'),dict(key_command='identity_information'),'Scope is actual CSRK distribution occurrence, not arbitrary key-distribution command.')
add(54,'key_distribution',[sc,eq('dut_tx',True),isin('key_command',['identity_information','identity_address_information','signing_information'])],OR(AND(isin('key_command',['identity_information','identity_address_information']),eq('identity_negotiated',True)),AND(eq('key_command','signing_information'),eq('signing_negotiated',True))),dict(method='sc_passkey',dut_tx=True,key_command='identity_information'),dict(identity_negotiated=True),dict(identity_negotiated=False),'Scoped SC identity/signing command checked against independently established negotiated flags.')
add(55,'key_distribution',[sc,eq('phase3_started',True)],eq('generated_key_encryption',True),dict(method='sc_passkey',phase3_started=True),dict(generated_key_encryption=True),dict(generated_key_encryption=False),'Encryption verified to use this pairing Phase 2 LTK at first distribution.')
add(57,'identity_validation',[sc,eq('identity_validated',True)],eq('identity_reconnected_with_pairing_ltk',True),dict(method='sc_passkey',identity_validated=True),dict(identity_reconnected_with_pairing_ltk=True),dict(identity_reconnected_with_pairing_ltk=False),'Internal identity validity decision and reconnection key/address identity independently observed.')
for n,cmd in [(58,'identity_information'),(59,'identity_address_information'),(62,'signing_information')]:
    add(n,'key_distribution',[eq('dut_tx',True),eq('key_command',cmd)],eq('generated_key_encryption',True),dict(dut_tx=True,key_command=cmd),dict(generated_key_encryption=True),dict(generated_key_encryption=False),'Encryption under generated key at observed DUT command transmission.')
for n,kind,val in [(60,'public',0),(61,'static_random',1)]:
    add(n,'key_distribution',[eq('dut_tx',True),eq('key_command','identity_address_information'),eq('address_kind',kind)],eq('addr_type',val),dict(dut_tx=True,key_command='identity_address_information',address_kind=kind),dict(addr_type=val),dict(addr_type=1-val),'Actual address classification must be known independently of AddrType.')
for n,cmd in [(63,'public_key'),(64,'dhkey_check')]:
    add(n,'wire_pdu',[eq('dut_tx',True),eq('wire_command',cmd)],sc,dict(dut_tx=True,wire_command=cmd),dict(method='sc_just_works'),dict(method='legacy'),'Actual negotiated method at observed DUT command.')
add(65,'encryption_start',[role,eq('after_pause',True),eq('ltk_available',False)],AND(eq('ll_action','terminate'),eq('error_code',6)),dict(role='responder',after_pause=True,ltk_available=False),dict(ll_action='terminate',error_code=6),dict(ll_action='reject',error_code=6),'Distinct post-pause branch; not ordinary encryption start.')
add(66,'encryption_start',[role,eq('encryption_supported',True),eq('enc_req_received',True),eq('prior_ack',True),eq('other_failure',False)],eq('ll_action','enc_rsp'),dict(role='responder',encryption_supported=True,enc_req_received=True,prior_ack=True,other_failure=False),dict(ll_action='enc_rsp'),dict(ll_action='other'),'Resolved next action after applicable request and acknowledgment; other allowed failures excluded.')
add(67,'encryption_start',[role,eq('ltk_available',True),eq('session_key_calculated',True),eq('other_failure',False)],eq('ll_action','start_enc_req'),dict(role='responder',ltk_available=True,session_key_calculated=True,other_failure=False),dict(ll_action='start_enc_req'),dict(ll_action='other'),'Resolved next DUT action after session-key computation.')
add(68,'encryption_start',[role,eq('ll_action','start_enc_req')],eq('encrypted',False),dict(role='responder',ll_action='start_enc_req'),dict(encrypted=False),dict(encrypted=True),'Actual wire protection state, not capture decoder status.')
add(69,'encryption_start',[role,eq('initiator_start_rsp_received',True)],AND(eq('ll_action','start_enc_rsp'),eq('encrypted',True)),dict(role='responder',initiator_start_rsp_received=True),dict(ll_action='start_enc_rsp',encrypted=True),dict(ll_action='start_enc_rsp',encrypted=False),'Resolved DUT response and actual encryption state.')
# R070: this fact refers to completion of LL encryption, not SMP pairing success.
add(70,'encryption_start',[eq('ll_encryption_completed',True)],eq('host_encryption_event',True),dict(ll_encryption_completed=True),dict(host_encryption_event=True),dict(host_encryption_event=False),'LL encryption completion and local notification independently observed.')

# Explicit residual limitations after source review. Avoid executable shells that
# merely compare a manually assigned 'requirement satisfied' bit.
BLOCKED = {
  23:'Need evidence of flag processing/keypress effect, not just advertised flag.',
  26:'Fresh generation requires RNG instrumentation; equal random values alone do not prove reuse.',
  28:'Need independently instrumented nonce-generation events for each round.',
  34:'Need actual DUT receipt and causal evidence of processing/ignoring reserved opcode.',
  43:'Need configured growth policy, cap, decay history and same claimant identity; increase alone is insufficient.',
  46:'Need internal security-property check evidence and policy interpretation, not a success flag.',
  47:'Need internal check evidence and existing key security properties.',
  53:'Need full ordered, direction-attributed key-distribution transcript and negotiated key flags.',
  56:'Need typed security-property vectors for distributed keys and actual LTK.',
  71:'Need step-specific classification of unexpected PDU, actual receipt and transition evidence.',
  72:'Need same step-specific classification and independently correlated host notification.',
}


def build_rule(candidate):
    n=int(candidate['requirement_id'].split('-')[-1])
    if n not in CONTRACTS:
        if candidate['contract'] != 'blocked': return compile_candidate(candidate)
        return None
    scope,pre,test,base,good,bad,note=CONTRACTS[n]
    return {'rule_format':'0.1','rule_id':'RULE-R1-%03d'%n,'requirement_id':candidate['requirement_id'],
            'title':candidate['title'],'description':note,'spec':copy.deepcopy(candidate['spec']),
            'preconditions':[eq('scope',scope),*[p for p in pre if p!=eq('wire_complete',True)]], 'required_events':[p for p in pre if p==eq('wire_complete',True)], 'observation_requirements':[],
            'verdict_conditions':{'pass':test,'fail':NOT(test)},'status':'pending_review','review':{'history':[]},
            'provenance':{'generated_by':'ChatGPT GPT-6.2 interactive AI-assisted construction','generated_on':'2026-12-04',
                          'pipeline':'stage42-round2','pdf_reference':candidate['pdf_reference'],
                          'clause_text_sha256':candidate['clause_text_sha256'],'evidence_status':'synthetic_scoped_facts_only'}}


def make_trace(values):
    return {'trace_format':'0.1','source':{'file':'synthetic-round2','kind':'synthetic'},'steps':[], 'mutation':None,
            'scoped_facts':{'occurrence_id':'synthetic-occurrence','facts':{k:{'value':v,'ref':{'artifact_sha256':'f'*64,'location':k}} for k,v in values.items()}}}

# Additional distinct requirements: complete SMP SDU size excludes L2CAP/LL
# headers and includes the SMP opcode. No length inferred from a partial frame.
# Reference anchors are verified against the archived source and PDF separately.
EXTRA = [
 (73,'3.5.2','Responder CT2 bit when h7 supported','The CT2 field is a 1-bit flag that shall be set to 1 upon transmission to indicate support for the h7 function.',55),
 (74,'3.5.2','Legacy selection when SC not mutually supported','If both devices support LE Secure Connections pairing, then LE Secure Connections pairing shall be used, otherwise LE Legacy pairing shall be used.',55),
 (75,'3.5.8','Keypress notification type encoding','Notification Type can take one of the following values:',61),
 (76,'3.5.2','Pairing Response SDU length','Figure 3.4: Pairing Response Packet',54),
 (77,'3.5.3','Pairing Confirm SDU length','Confirm value (16 octets)',56),
 (78,'3.5.4','Pairing Random SDU length','Random value (16 octets)',57),
 (79,'3.5.5','Pairing Failed SDU length','Figure 3.7: Pairing Failed Packet',58),
 (80,'3.5.6','Pairing Public Key SDU length','Figure 3.8: Pairing Public Key PDU',60),
 (81,'3.5.7','DHKey Check SDU length','Figure 3.9: Pairing DHKey Check PDU',60),
 (82,'3.5.8','Keypress Notification SDU length','Figure 3.10: Pairing Keypress Notification PDU',61),
 (83,'3.6.4','Identity Information SDU length','Identity Resolving Key (16 octets)',66),
 (84,'3.6.5','Identity Address Information SDU length','BD_ADDR (6 octets)',67),
 (85,'3.6.6','Signing Information SDU length','Signature Key (16 octets)',68),
 (86,'3.6.1','Non-SC responder initiator LinkKey flag zero','Devices not supporting LE Secure Connections shall set this bit to zero and ignore it on reception.',63),
 (87,'3.6.1','Non-SC responder responder LinkKey flag zero','Devices not supporting LE Secure Connections shall set this bit to zero and ignore it on reception.',63),
]
add(73,'feature_exchange',[role,eq('response_seen',True),eq('h7_supported',True)],cmp(B('response_auth',32),'eq',C(32)),dict(role='responder',response_seen=True,h7_supported=True),dict(response_auth=32),dict(response_auth=0),'Only mandatory positive capability condition; not a claim about support inferred from the flag.')
add(74,'feature_exchange',[role,OR(eq('dut_sc',False),eq('peer_sc',False))],eq('method','legacy'),dict(role='responder',dut_sc=True,peer_sc=False),dict(method='legacy'),dict(method='sc_passkey'),'Only when pairing proceeds and SC is not mutually supported.')
add(75,'wire_pdu',[eq('dut_tx',True),eq('wire_command','keypress'),eq('wire_complete',True)],isin('wire_notification_type',list(range(5))),dict(dut_tx=True,wire_command='keypress',wire_complete=True),dict(wire_notification_type=4),dict(wire_notification_type=5),'Core 5.0 Table 3.8; encoding only, not eligibility for keypress use.')
for n,cmd,length in [(76,'pairing_response',7),(77,'pairing_confirm',17),(78,'pairing_random',17),(79,'pairing_failed',2),(80,'public_key',65),(81,'dhkey_check',17),(82,'keypress',2),(83,'identity_information',17),(84,'identity_address_information',8),(85,'signing_information',17)]:
    add(n,'wire_pdu',[eq('dut_tx',True),eq('wire_command',cmd),eq('wire_complete',True)],eq('wire_length',length),dict(dut_tx=True,wire_command=cmd,wire_complete=True),dict(wire_length=length),dict(wire_length=length+1),'Length of complete reassembled SMP SDU, including Code octet, excluding transport headers.')
for n,side in [(86,'initiator'),(87,'responder')]:
    key='response_'+side+'_keys'
    add(n,'feature_exchange',[role,eq('response_seen',True),eq('dut_sc',False)],cmp(B(key,8),'eq',C(0)),dict(role='responder',response_seen=True,dut_sc=False),{key:0},{key:8},'Specific LinkKey bit in the named response field when DUT does not support LE SC.')


def extra_candidates():
    from .round1 import get_clause, clause_digest, sha
    from .clauses import normalize
    pdf='data/Core_v5.0_SMP.pdf'
    for n,clause,title,anchor,page in EXTRA:
        source=get_clause('Vol 3, Part H',clause)
        if normalize(anchor) not in normalize(source['text']): raise ValueError('extra source anchor: '+str(n))
        yield {'requirement_id':'REQ-R1-%03d'%n,'title':title,'contract':'blocked',
               'spec':{'version':'5.0','volume_part':'Vol 3, Part H','clause':clause,'page':source['page'],'source':source['source'],'text':anchor},
               'pdf_reference':{'path':pdf,'sha256':sha((ROOT/pdf).read_bytes()),'pdf_page_1_based':page,'printed_page':page+2288},
               'clause_text_sha256':clause_digest(source)}


def catalogue():
    return read_catalogue()['requirements']+list(extra_candidates())


def generate():
    """Write proposed-only executable rules plus complete per-candidate disposition."""
    OUT.mkdir(parents=True,exist_ok=True)
    proposed=OUT/'proposed'; proposed.mkdir(exist_ok=True)
    records=[]
    for candidate in catalogue():
        n=int(candidate['requirement_id'].split('-')[-1]); rule=build_rule(candidate)
        if rule is None:
            records.append({'requirement_id':candidate['requirement_id'],'title':candidate['title'],'status':'blocked','reason':BLOCKED[n],'spec':candidate['spec'],'pdf_reference':candidate['pdf_reference']}); continue
        errors=validate_rule(rule)
        if errors: raise ValueError(str(errors))
        (proposed/(rule['rule_id']+'.json')).write_text(json.dumps(rule,indent=2)+'\n')
        records.append({'requirement_id':rule['requirement_id'],'title':rule['title'],'status':'pending_review','rule_id':rule['rule_id'],'evidence_status':rule['provenance']['evidence_status'],'scope_note':rule['description'],'spec':rule['spec'],'pdf_reference':rule['provenance']['pdf_reference']})
    (OUT/'review.json').write_text(json.dumps(records,indent=2)+'\n')
    return records


def audit():
    verify_catalogue()  # source integrity and original drafts
    records=json.loads((OUT/'review.json').read_text()); candidates=catalogue()
    if len(records)!=len(candidates): raise ValueError('review count mismatch')
    signatures=set(); expected=set(); total=0
    for record,candidate in zip(records,candidates):
        if record['requirement_id']!=candidate['requirement_id']: raise ValueError('review ID mismatch')
        rule=build_rule(candidate)
        if rule is None:
            if record['status']!='blocked': raise ValueError('missing blocker')
            continue
        if validate_rule(rule): raise ValueError('invalid rule')
        p=OUT/'proposed'/(rule['rule_id']+'.json'); expected.add(p.name)
        if json.loads(p.read_text())!=rule: raise ValueError('rule differs: '+p.name)
        signature=json.dumps({k:rule[k] for k in ('preconditions','required_events','observation_requirements','verdict_conditions')},sort_keys=True)
        if signature in signatures: raise ValueError('duplicate contract '+p.name)
        signatures.add(signature); total+=1
    if expected!={p.name for p in (OUT/'proposed').glob('*.json')}: raise ValueError('unexpected rule files')
    return {'candidate_requirements':len(records),'executable_drafts':total,'blocked':len(records)-total,
            'new_scoped_fact_drafts':len(CONTRACTS),'original_observed_field_drafts':5,'original_logical_drafts':7,
            'human_approved':0,'real_campaign_evaluation_ready':False,'llm_calls':0}
