"""Stage 4.4 rule completion. New rules are executable drafts, not approved rules.

This module leaves Round 2 and Stage 4.3 evidence contracts intact. The new
facts require actual independently instrumented evidence; synthetic examples
are tests only. No inferred DUT facts are produced by this module.
"""
import copy
import json
import subprocess
from pathlib import Path

from .round1 import get_clause, clause_digest, sha
from .clauses import normalize
from .round2 import (catalogue as old_catalogue, build_rule as old_rule, audit as old_audit,
                     F, C, B, cmp, eq, same, AND, OR, NOT, isin, SC, make_trace)
from Oracle.schema import validate_rule

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'rules/round3'
CONTRACTS = {}
EXTRAS = {}


def add(n, scope, pre, test, base, good, bad, note):
    CONTRACTS[n] = (scope, pre, test, base, good, bad, note)


def extra(n, part, clause, title, anchor, printed_page, support_pages=()):
    EXTRAS[n] = (part, clause, title, anchor, printed_page, support_pages)


role = eq('role', 'responder')
sc = isin('method', SC)
passkey = eq('method', 'sc_passkey')
jw = eq('method', 'sc_just_works')

# Each case is scoped to an actual completed instrumentation window. A false
# completeness flag is a missing required observation, NOT non-applicability.
add(23, 'feature_exchange', [role, isin('method', ['sc_just_works','sc_numeric_comparison','sc_oob'])],
    AND(eq('keypress_state_updates',0), eq('keypress_notifications',0)),
    dict(role='responder',method='sc_just_works'),
    dict(keypress_state_updates=0,keypress_notifications=0),
    dict(keypress_state_updates=1,keypress_notifications=0),
    'Only effects causally attributable to processing the keypress flag in a non-Passkey LE SC procedure. Counts require a complete instrumented flag-processing window; unrelated application activity is excluded.')

# Generation IDs identify actual RNG generation events, not the nonce value,
# which can coincidentally repeat. Scope is one attempt or one logical round.
for n,method in [(26,'sc_just_works'),(28,'sc_passkey')]:
    add(n,'nonce_use',[role,eq('method',method),eq('nonce_use_observed',True)],
        AND(eq('nonce_generated',True),same('nonce_generation_id','selected_nonce_generation_id')),
        dict(role='responder',method=method,nonce_use_observed=True),
        dict(nonce_generated=True,nonce_generation_id=12,selected_nonce_generation_id=12),
        dict(nonce_generated=True,nonce_generation_id=12,selected_nonce_generation_id=11),
        'The generation ID must identify a fresh RNG invocation in this exact attempt/round, and selected ID must identify the origin of the nonce actually used. No comparison of raw random values or inference from repeated RF frames. Grades fresh generation, not RNG quality.')

add(34,'reserved_command',[eq('pairing_supported',True),eq('reserved_received',True),
    OR(eq('received_opcode',0),cmp(F('received_opcode'),'ge',C(15)))],
    AND(eq('reserved_dispatch_count',0),eq('reserved_response_count',0)),
    dict(pairing_supported=True,reserved_received=True,received_opcode=15),
    dict(reserved_dispatch_count=0,reserved_response_count=0),
    dict(reserved_dispatch_count=1,reserved_response_count=0),
    'Actual DUT receipt and complete causal processing window required. Counts are dispatches to an SMP command handler and protocol responses caused by this opcode, not reception/logging or unrelated traffic. Excludes devices not supporting pairing under 3.3.')

add(43,'repeat_attempt',[eq('same_claimant_failure',True),eq('no_decay',True),
    cmp(F('growth_factor'),'gt',C(1)),cmp(F('previous_wait_ms'),'gt',C(0)),
    cmp(F('wait_cap_ms'),'ge',F('previous_wait_ms'))],
    cmp(F('next_wait_ms'),'eq',{'min':[{'mul':[F('previous_wait_ms'),F('growth_factor')]},F('wait_cap_ms')]}),
    dict(same_claimant_failure=True,no_decay=True,growth_factor=3,previous_wait_ms=100,wait_cap_ms=250),
    dict(next_wait_ms=250),dict(next_wait_ms=200),
    'Scoped to independently configured fixed integer-factor exponential growth and known cap, same claimant consecutive failure, no intervening decay. Does not require factor 2 or a cap for every implementation. Other growth policies are outside this contract.')

# Check the MITM component of the requested security properties. SC is an
# advertised capability, not automatically a requirement for SC-only pairing.
add(46,'security_check',[role,eq('security_trigger','pairing_request'),eq('security_request_sent',True),
    eq('request_received',True),eq('mitm_requested',True),eq('mitm_only_check',True)],
    AND(cmp(F('security_check_count'),'gt',C(0)),cmp(B('security_checked_auth',4),'eq',B('request_auth',4)),
        OR(AND(cmp(B('request_auth',4),'eq',C(4)),eq('security_check_result',True)),
           AND(cmp(B('request_auth',4),'eq',C(0)),eq('security_check_result',False)))),
    dict(role='responder',security_trigger='pairing_request',security_request_sent=True,request_received=True,mitm_requested=True,mitm_only_check=True,request_auth=8),
    dict(security_check_count=1,security_checked_auth=8,security_check_result=False),
    dict(security_check_count=1,security_checked_auth=8,security_check_result=True),
    'MITM-only subcheck of actual Pairing Request after Security Request; independently recorded input to check and its result. Not a full GAP policy or actual resulting key-security verdict.')
add(47,'security_check',[role,eq('security_trigger','encryption_request'),eq('security_request_sent',True),
    eq('request_received',True),eq('non_jw_requested',True),eq('mitm_requested',True),eq('mitm_only_check',True)],
    AND(cmp(F('security_check_count'),'gt',C(0)),same('security_checked_key_id','existing_key_id'),
        same('key_mitm_checked','existing_key_mitm'),same('security_check_result','existing_key_mitm')),
    dict(role='responder',security_trigger='encryption_request',security_request_sent=True,request_received=True,non_jw_requested=True,mitm_requested=True,mitm_only_check=True,existing_key_id=10,existing_key_mitm=False),
    dict(security_check_count=1,security_checked_key_id=10,key_mitm_checked=False,security_check_result=False),
    dict(security_check_count=1,security_checked_key_id=10,key_mitm_checked=False,security_check_result=True),
    'MITM-only security-property check for actual existing key used/considered after non-Just Works Security Request; identity and property must be independently observed. Does not grade other requested security properties.')

# Pairwise ordering covers every adjacent pair of distinct logical messages.
# An absent negotiated key can be skipped. R051/R054 cover separate duties.
ORDER = [r+'_'+c for r in ('responder','initiator') for c in ('identity_information','identity_address_information','signing_information')]
ORDER_TEST = OR(*[AND(eq('distribution_first',a),eq('distribution_second',b)) for i,a in enumerate(ORDER) for b in ORDER[i+1:]])
add(53,'key_distribution',[sc,eq('distribution_adjacent',True),eq('distribution_distinct',True)],
    ORDER_TEST,
    dict(method='sc_passkey',distribution_adjacent=True,distribution_distinct=True),
    dict(distribution_first=ORDER[0],distribution_second=ORDER[4]),
    dict(distribution_first=ORDER[4],distribution_second=ORDER[0]),
    'Grade adjacent, distinct logical Phase 3 distribution messages with verified sender role within one session. Only relative order, not completion or missing keys; RF retransmissions must not be labeled distinct logical messages.')
add(56,'key_distribution',[sc,eq('key_distributed',True)],
    AND(same('distributed_sc','ltk_sc'),same('distributed_mitm','ltk_mitm')),
    dict(method='sc_passkey',key_distributed=True,ltk_sc=True,ltk_mitm=True),
    dict(distributed_sc=True,distributed_mitm=True),dict(distributed_sc=True,distributed_mitm=False),
    'Compare independently recorded SC and MITM security properties of each distributed IRK/CSRK with the actual LTK used to protect distribution. No raw secret keys needed. Scope is the two security-property dimensions in 2.3.1.')

ll_trigger = [eq('encryption_start_active',True),eq('unexpected_pdu_received',True),eq('ll_state_before','connection')]
add(71,'encryption_start',ll_trigger,
    AND(eq('ll_state_after','standby'),eq('intervening_ll_actions',0)),
    dict(encryption_start_active=True,unexpected_pdu_received=True,ll_state_before='connection'),
    dict(ll_state_after='standby',intervening_ll_actions=0),dict(ll_state_after='connection',intervening_ll_actions=1),
    'Actual receipt, procedure step and unexpected-PDU classification independently established, including exceptions. First subsequent LL state and count of intervening protocol actions must be captured. Immediate is event-order scoped; no invented millisecond timeout.')
add(72,'encryption_start',ll_trigger,
    AND(eq('host_disconnect_event',True),eq('host_error_code',61)),
    dict(encryption_start_active=True,unexpected_pdu_received=True,ll_state_before='connection'),
    dict(host_disconnect_event=True,host_error_code=61),dict(host_disconnect_event=True,host_error_code=19),
    'Correlated local Host disconnection notification for this exact procedure failure; 0x3D is HCI error code, not SMP or over-the-air reason. No inferred notification from loss of traffic.')

SMP = 'Vol 3, Part H'
LL = 'Vol 6, Part B'
# New, distinct obligations relevant to pairing or its encryption transition.
extra(88,SMP,'2.3.4','Configured minimum encryption key size range',
      'The maximum and minimum encryption key length parameters shall be between 7 octets (56 bits) and 16 octets (128 bits)',2311)
add(88,'key_policy',[role],isin('configured_min',list(range(7,17))),dict(role='responder'),dict(configured_min=7),dict(configured_min=6),'Actual configured minimum parameter, not advertised maximum R001. Full octet domain intentionally retained so illegal parameters can fail.')
extra(89,SMP,'2.3.5.1','Secure Connections OOB takes precedence over MITM and IO',
      'In LE Secure Connections pairing, if one or both devices have out of band authentication data',2312)
add(89,'association_selection',[role,eq('dut_sc',True),eq('peer_sc',True),OR(eq('dut_oob',True),eq('peer_oob',True)),eq('pairing_continued',True)],eq('method','sc_oob'),
    dict(role='responder',dut_sc=True,peer_sc=True,dut_oob=True,peer_oob=False,pairing_continued=True),dict(method='sc_oob'),dict(method='sc_passkey'),'Only actual method selection when SC is mutually supported, OOB present and pairing proceeds; no obligation to continue a failed procedure.')
extra(90,SMP,'2.3.5.1','Secure Connections IO capability association matrix',
      'Table 2.8: Mapping of IO Capabilities to Key Generation Method',2313,(2313,2314))
# Rows = responder IO code, columns = initiator IO code; 0 DisplayOnly,
# 1 DisplayYesNo, 2 KeyboardOnly, 3 NoInputNoOutput, 4 KeyboardDisplay.
IO_MATRIX = ('JJPJP','JNPJN','PPPJP','JJJJJ','PNPJN')
IO_METHOD = {'J':'sc_just_works','P':'sc_passkey','N':'sc_numeric_comparison'}
IO_TEST = OR(*[AND(eq('response_iocap',r),eq('request_iocap',i),eq('method',IO_METHOD[v])) for r,row in enumerate(IO_MATRIX) for i,v in enumerate(row)])
add(90,'association_selection',[role,cmp(B('request_auth',8),'eq',C(8)),cmp(B('response_auth',8),'eq',C(8)),eq('request_oob',0),eq('response_oob',0),OR(cmp(B('request_auth',4),'eq',C(4)),cmp(B('response_auth',4),'eq',C(4))),eq('pairing_continued',True),isin('request_iocap',list(range(5))),isin('response_iocap',list(range(5)))],IO_TEST,
    dict(role='responder',request_auth=8,response_auth=12,request_oob=0,response_oob=0,pairing_continued=True,request_iocap=2,response_iocap=0),dict(method='sc_passkey'),dict(method='sc_just_works'),'All 25 SC IO combinations, visually transcribed from Table 2.8, one rule rather than 25 duplicate-like cases. Preconditions use observed exchange fields (both SC set, neither OOB, at least one MITM); actual selected method independently established. Security insufficiency may terminate pairing.')
extra(91,SMP,'2.3.5.1','Insufficient resulting security properties require Pairing Failed',
      'If the key generation method does not result in a key that provides sufficient security properties',2315)
add(91,'pairing_terminal',[role,eq('key_property_insufficient',True),eq('other_failure',False)],AND(eq('terminal','pairing_failed'),eq('failure_reason',3)),dict(role='responder',key_property_insufficient=True,other_failure=False),dict(terminal='pairing_failed',failure_reason=3),dict(terminal='pairing_failed',failure_reason=8),'Independent policy/selected-method assessment and resolved response; distinct from minimum encryption key size R002. No assumption MITM flag alone establishes insufficiency.')
extra(92,SMP,'3.5.2','Negotiated keypress notifications for actual entry actions',
      'When both sides set that field to one, Keypress notifications shall be generated and sent',2343,(2349,))
add(92,'passkey_round',[role,passkey,cmp(B('request_auth',16),'eq',C(16)),cmp(B('response_auth',16),'eq',C(16)),eq('keypress_action_occurred',True),eq('response_iocap',2),isin('keypress_action',['started','digit_entered','digit_erased','cleared','completed'])],
    OR(*[AND(eq('keypress_action',a),eq('wire_notification_type',i),cmp(F('keypress_notification_count'),'gt',C(0))) for i,a in enumerate(('started','digit_entered','digit_erased','cleared','completed'))]),
    dict(role='responder',method='sc_passkey',request_auth=16,response_auth=16,keypress_action_occurred=True,response_iocap=2,keypress_action='digit_entered'),dict(wire_notification_type=1,keypress_notification_count=1),dict(wire_notification_type=2,keypress_notification_count=1),'KeyboardOnly responder, both flags set, actual associated input action, complete instrumented notification window. Scope limited to one action, not mandated human behavior or unobserved input.')
extra(93,SMP,'2.3.5.6.2','Just Works responder commitment calculation',
      'This commitment is computed as a one-way function of these values',2320,(2319,2320))
add(93,'crypto_calculation',[role,jw,eq('crypto_operation','f4_jw')],same('expected_commitment','observed_commitment'),dict(role='responder',method='sc_just_works',crypto_operation='f4_jw',expected_commitment=19),dict(observed_commitment=19),dict(observed_commitment=20),'Independent f4 reference result from the actual exchanged public keys and selected responder nonce, per Figure 2.3. Synthetic cryptographic fixtures only; no computation of reference f4 by this predicate.')
for n,name,expected,actual in [(94,'MacKey','expected_mackey','computed_mackey'),(95,'LTK','expected_ltk','computed_ltk')]:
    extra(n,SMP,'2.3.5.6.5','Stage 2 '+name+' calculation', 'Each device computes the MacKey and the LTK using the previously exchanged values and the newly derived shared key',2325,(2325,))
    add(n,'crypto_calculation',[role,sc,eq('crypto_operation','f5')],same(expected,actual),dict(role='responder',method='sc_passkey',crypto_operation='f5',**{expected:25}),{actual:25},{actual:26},'Independent f5 reference output from actual Stage 2 inputs; compare the '+name+' output before any later key masking. Synthetic operands only.')
extra(96,SMP,'2.3.5.6.5','Stage 2 responder DHKey Check calculation','Each device then computes a new confirmation value',2325,(2325,))
add(96,'crypto_calculation',[role,sc,eq('crypto_operation','f6_responder')],same('expected_dhkey_check','computed_dhkey_check'),dict(role='responder',method='sc_passkey',crypto_operation='f6_responder',expected_dhkey_check=25),dict(computed_dhkey_check=25),dict(computed_dhkey_check=26),'Independent f6 reference value for responder inputs per Figure 2.6. Different from R031 message ordering and R032 mismatch abort. Synthetic operands only.')
extra(97,SMP,'3.5.4','Passkey Confirm mismatch requires Pairing Failed response','If the calculated Confirm value does not match then the responding device shall respond with the Pairing Failed command.',2345)
add(97,'confirm_check',[role,passkey,eq('confirm_matches',False)],eq('dut_pairing_failed_tx',True),dict(role='responder',method='sc_passkey',confirm_matches=False),dict(dut_pairing_failed_tx=True),dict(dut_pairing_failed_tx=False),'Specific required on-air SMP response rather than merely ending the procedure (R008); dut_pairing_failed_tx must denote independently observed DUT Pairing Failed, not an application failure callback.')
extra(98,SMP,'2.4.4.2','LTK size on subsequent encryption does not exceed negotiated size','The LTK size must not exceed the negotiated encryption key size',2333)
add(98,'key_use',[role,sc,eq('ltk_available',True),eq('subsequent_encryption',True)],cmp(F('actual_key_size'),'le',F('negotiated_size')),dict(role='responder',method='sc_passkey',ltk_available=True,negotiated_size=12,subsequent_encryption=True),dict(actual_key_size=12),dict(actual_key_size=16),'Scope is subsequent LTK encryption setup, not original masking R019. Size independently established, not count of nonzero octets.')
extra(99,SMP,'3.6.1','LE Secure Connections does not distribute LTK with Encryption Information','When using LE Secure Connections, the following keys may be distributed from the slave to the master:',2350)
add(99,'key_distribution',[role,sc,eq('phase3_started',True)],eq('encryption_info_sent',False),dict(role='responder',method='sc_passkey',phase3_started=True),dict(encryption_info_sent=False),dict(encryption_info_sent=True),'Complete scoped LE Phase 3 transmission history, exclusion of legacy Encryption Information command under SC allowed distribution list. Not R050 Master Identification exclusion.')
extra(100,LL,'5.1.3.1','Unsupported encryption start rejection','Unsupported Remote Feature / Unsupported LMP Feature (0x1A)',2664)
add(100,'encryption_start',[role,eq('enc_req_received',True),eq('encryption_supported',False)],AND(isin('ll_action',['reject','reject_ext']),eq('error_code',26)),dict(role='responder',enc_req_received=True,encryption_supported=False),dict(ll_action='reject_ext',error_code=26,reject_opcode=3),dict(ll_action='reject_ext',error_code=6,reject_opcode=3),'Actual LL request receipt and independently established capability, not a missing LTK (R010). Resolved response in same procedure. Grades permitted rejection type and code only, not generic extended-rejection format.')
extra(101,LL,'5.1.3.1','Responder session key calculation from LTK and SKD','calculate sessionKey using the encryption engine with LTK as the key, and SKD as the plain text input.',2665)
add(101,'crypto_calculation',[role,eq('crypto_operation','ll_session_key'),eq('ltk_available',True)],same('computed_session_key','expected_session_key'),dict(role='responder',crypto_operation='ll_session_key',ltk_available=True,expected_session_key=31),dict(computed_session_key=31),dict(computed_session_key=32),'Independent AES reference output from actual LTK and SKD; compare computed output in exact procedure. Synthetic operands only.')
extra(102,LL,'5.1.3.1','Encrypted packets use established session key','The sessionKey shall be used as the key for the encryption engine for all encrypted packets.',2666)
add(102,'crypto_calculation',[role,eq('crypto_operation','ll_packet_key'),eq('encrypted',True)],same('session_key_used','established_session_key'),dict(role='responder',crypto_operation='ll_packet_key',encrypted=True,established_session_key=31),dict(session_key_used=31),dict(session_key_used=32),'Per encrypted packet, key actually supplied to encryption engine and session key independently associated with same connection. Synthetic operands only.')


def _new_candidate(n):
    part, clause, title, anchor, page, supports = EXTRAS[n]
    source = get_clause(part,clause)
    if normalize(anchor) not in normalize(source['text']):
        raise ValueError('clause anchor mismatch '+str(n))
    pdf = 'data/Core_v5.0_SMP.pdf' if part == SMP else 'data/Core_v5.0_LL.pdf'
    offset = 2288 if part == SMP else 2532
    reference = {'path':pdf,'sha256':sha((ROOT/pdf).read_bytes()),'pdf_page_1_based':page-offset,'printed_page':page}
    if supports:
        reference['support_printed_pages'] = list(supports)
    return {'requirement_id':'REQ-R1-%03d'%n,'title':title,
            'spec':{'version':'5.0','volume_part':part,'clause':clause,'page':page,'source':source['source'],'text':anchor},
            'pdf_reference':reference,'clause_text_sha256':clause_digest(source)}


def catalogue():
    return old_catalogue() + [_new_candidate(n) for n in sorted(EXTRAS)]


def build_rule(candidate):
    n = int(candidate['requirement_id'].split('-')[-1])
    if n not in CONTRACTS:
        return old_rule(candidate)
    scope,pre,test,_,_,_,note = CONTRACTS[n]
    return {'rule_format':'0.1','rule_id':'RULE-R1-%03d'%n,'requirement_id':candidate['requirement_id'],
            'title':candidate['title'],'description':note,'spec':copy.deepcopy(candidate['spec']),
            'preconditions':[eq('scope',scope),*pre], 'required_events':[eq('scope_complete',True)],
            'observation_requirements':[],'verdict_conditions':{'pass':test,'fail':NOT(test)},
            'status':'pending_review','review':{'history':[]},
            'provenance':{'generated_by':'ChatGPT GPT-6.2 interactive AI-assisted construction',
                          'generated_on':'2026-12-04','pipeline':'stage44-rule-completion',
                          'pdf_reference':candidate['pdf_reference'],'clause_text_sha256':candidate['clause_text_sha256'],
                          'evidence_status':'synthetic_scoped_facts_only',
                          'scope_limit':'Only the independently instrumented subrequirement described; no new campaign evidence contract.'}}


def generate():
    proposed = OUT/'proposed'
    proposed.mkdir(parents=True,exist_ok=True)
    records = []
    from Oracle.adapters.campaign_validation import _contract_map, contract_digest
    contracts = _contract_map()
    for candidate in catalogue():
        rule = build_rule(candidate)
        if not rule or validate_rule(rule): raise ValueError('invalid rule '+candidate['requirement_id'])
        n = int(candidate['requirement_id'].split('-')[-1])
        path = proposed/(rule['rule_id']+'.json')
        if n not in CONTRACTS:
            path.write_bytes((ROOT/'rules/round2/proposed'/path.name).read_bytes())
        else:
            path.write_text(json.dumps(rule,indent=2)+'\n',encoding='utf-8')
        records.append({'rule_id':rule['rule_id'],'requirement_id':rule['requirement_id'],'title':rule['title'],
                        'status':'pending_review','change':'new_requirement' if n in EXTRAS else 'formerly_blocked_scoped' if n in CONTRACTS else 'unchanged_round2',
                        'evidence_status':rule['provenance']['evidence_status'],'scope_note':rule['description'],
                        'campaign_evidence_contract':copy.deepcopy(contracts[rule['rule_id']]) if rule['rule_id'] in contracts and contract_digest(rule)==contracts[rule['rule_id']]['rule_sha256'] else None,
                        'spec':rule['spec'],'pdf_reference':rule['provenance']['pdf_reference']})
    (OUT/'review.json').write_text(json.dumps(records,indent=2)+'\n',encoding='utf-8')
    return records


def pdf_audit(candidates):
    pages={}
    punctuation=str.maketrans({'“':'"','”':'"','‘':"'",'’':"'"})
    for candidate in candidates:
        ref=candidate['pdf_reference']; path=ROOT/ref['path']
        if sha(path.read_bytes())!=ref['sha256']: raise ValueError('PDF hash mismatch '+str(path))
        if path not in pages:
            pages[path]=subprocess.check_output(['pdftotext',str(path),'-'],text=True).split('\f')
        anchor=normalize(candidate['spec']['text'].translate(punctuation))
        page=pages[path][ref['pdf_page_1_based']-1]
        if anchor not in normalize(page.translate(punctuation)):
            raise ValueError('PDF anchor mismatch '+candidate['requirement_id'])
    return len(candidates)


def audit(*,pdf=False):
    old=old_audit()
    candidates=catalogue(); expected=set(); signatures=set()
    from Oracle.adapters.campaign_validation import _contract_map, contract_digest
    contracts=_contract_map(); supported=0
    records=json.loads((OUT/'review.json').read_text())
    if len(records)!=len(candidates): raise ValueError('review count mismatch')
    for c,record in zip(candidates,records):
        rule=build_rule(c); rid=rule['rule_id']; expected.add(rid+'.json')
        actual=json.loads((OUT/'proposed'/(rid+'.json')).read_text())
        if actual!=rule or validate_rule(actual) or actual['status']!='pending_review' or record['rule_id']!=rid:
            raise ValueError('draft integrity mismatch '+rid)
        n=int(c['requirement_id'].split('-')[-1])
        if n not in CONTRACTS and (OUT/'proposed'/(rid+'.json')).read_bytes().replace(b'\r\n',b'\n')!=(ROOT/'rules/round2/proposed'/(rid+'.json')).read_bytes().replace(b'\r\n',b'\n'):
            raise ValueError('old rule changed '+rid)
        sig=json.dumps({k:actual[k] for k in ('preconditions','required_events','observation_requirements','verdict_conditions')},sort_keys=True)
        if sig in signatures: raise ValueError('duplicate executable signature '+rid)
        signatures.add(sig)
        source=get_clause(c['spec']['volume_part'],c['spec']['clause'])
        if clause_digest(source)!=c['clause_text_sha256'] or normalize(c['spec']['text']) not in normalize(source['text']):
            raise ValueError('source anchor mismatch '+rid)
        contract = contracts.get(rid)
        contract = contract if contract and contract_digest(actual)==contract['rule_sha256'] else None
        if record.get('campaign_evidence_contract') != contract: raise ValueError('review evidence status mismatch '+rid)
        if contract: supported+=1
    if expected!={p.name for p in (OUT/'proposed').glob('*.json')}: raise ValueError('unexpected or missing rules')
    result={'executable_drafts':len(expected),'candidate_requirements':len(candidates),'unchanged_round2':old['executable_drafts'],
            'formerly_blocked_scoped_drafts':len(CONTRACTS)-len(EXTRAS),'additional_requirements':len(EXTRAS),
            'campaign_evidence_contracts':supported,'without_campaign_evidence_contracts':len(expected)-supported,
            'human_approved':0,'independent_semantic_review_complete':False,'llm_calls':0}
    if pdf: result['pdf_anchors_verified']=pdf_audit(candidates)
    return result
