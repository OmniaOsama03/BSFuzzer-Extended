"""Review aids and a deliberately limited common-evidence projection.

No target approval, no inferred ground truth. Configuration is not negotiation,
packet names are not proof of LL delivery, and a missing packet is not a drop.
"""
import re
from Oracle.adapters.semfuzz import normalize_semfuzz_record, _safe_response_details, _PACKET_REPORT, _RESPONSE_PACKET_NAMES, _COUNT_REPORT

# These are review candidates, not equivalences to original LLM references.
# No rule is admitted to the target scope by this map.
CANDIDATES = {
    'pairing_request_pkt': (2,3,9,15,16,17,18,20,21,22,48,49,74,89,90,91),
    'pairing_public_key_pkt': (4,20,63),
    'pairing_confirm_pkt': (5,20,24,29,93,97),
    'pairing_random_pkt': (6,7,20,25,29,30,93,97),
    'pairing_dhkey_check_pkt': (7,20,31,32,64,96),
    'security_request_pkt': (35,44,45,46,47),
    'pairing_failed_pkt': (9,33,42,43),
    'll_enc_req_pkt': (10,65,66,67,68,69,70,71,72,100,101,102),
}


def common_trace(case):
    """Use only observations visible in the unchanged baseline's prompt.

    For fields, that is the mutation string and response report, not its
    prerequisite path. For state, that is the named input/output sequences.
    The original source was already checked by the source adapter. The common
    projection cannot establish any full observation window or cryptographic
    facts. It may be less expressive than the richer campaign adapter.
    """
    rec=case.get('llm_record')
    if not rec or case.get('trace') is None:
        return None
    branch=case['info']['branch']
    # The shared view may discard provenance detail, but it must not admit a
    # campaign observation whose original source failed the identity gate.
    try:
        if case['info']['source_kind']=='campaign':
            from Oracle.adapters.campaign_validation import _host_attribution
            if not _host_attribution(case['campaign_report'],case['trace']): return None
        if branch=='state':
            record={k:rec.get(k) for k in ('base_path','outputs','mutation','fuzz_result')}
        elif branch=='field':
            mutation=rec['mutation']; packet=mutation.split(',')[0]
            report=rec.get('fuzz_result')
            if not isinstance(report,str): return None
            if report.strip().lower()=='empty' or (_COUNT_REPORT.match(report) and int(_COUNT_REPORT.match(report).group(1))==0):
                names=[]
                if list(_PACKET_REPORT.finditer(report)): return None
            else:
                matches=list(_PACKET_REPORT.finditer(report))
                count=_COUNT_REPORT.match(report)
                if not count or int(count.group(1))!=len(matches) or not matches: return None
                names=[_RESPONSE_PACKET_NAMES.get(m.group(2)) for m in matches]
                if any(n is None for n in names) or _safe_response_details(report,names) is None: return None
            # Require the report to agree with the already normalized target's
            # packet sequence, rather than inventing observations from text.
            original=case['trace']; ms=(original.get('mutation') or {}).get('step')
            actual=[s for s in original['steps'] if s['index']==ms]
            if len(actual)!=1 or actual[0]['sent']!=packet or actual[0]['received']!=names: return None
            record={'base_path':'('+packet+')','outputs':'('+(','.join(names) or 'empty')+')',
                    'mutation':mutation,'fuzz_result':report}
        else: return None
        return normalize_semfuzz_record(record,'common_prompt_projection',case['info']['source_number'])
    except (TypeError,ValueError,KeyError,AttributeError):
        return None


def candidates(case, ref, rules, contracts):
    """Generate a prediction-free scope worksheet, never auto-include cases."""
    info=case['info']; rec=case.get('llm_record') or {}; mutation=rec.get('mutation')
    packet=mutation.split(',')[0] if isinstance(mutation,str) else None
    if packet and packet.startswith('smp_'): packet=packet[4:]
    ids=['RULE-R1-%03d'%n for n in CANDIDATES.get(packet,())]
    return {'case_id':info['case_id'],'trace_sha256':info['trace_sha256'],'reference_sha256':ref['sha256'],
            'pairing':info['pairing'],'configuration':info['configuration'],'branch':info['branch'],
            'mutation':mutation,'reference_status':ref['status'],'baseline_reference':ref['reference'],
            'source_status':info['status'],'trace_projected':case.get('trace') is not None,
            'observed_context':observed_context(case),
            'shared_projection_available':common_trace(case) is not None,
            'candidate_rules':[{'rule_id':rid,'title':rules[rid]['title'],'clause':rules[rid]['spec']['clause'],
                                'campaign_contract':rid in contracts} for rid in ids if rid in rules],
            'decision':'pending','note':'Candidates are not equivalent requirements. Review actual response obligation before inclusion; empty candidate list means no suggested match, not an automatically excluded case.'}


def output_identity(raw, record):
    """Check the original structured output against the exact case identity.

    Preserve all original text; do not salvage embedded prompt examples or
    adjudicate response compliance here. Inexact state sequence echoes abstain.
    """
    if raw.get('status')!='parsed': return {'status':'not_parsed'}
    parsed=raw.get('parsed_output'); record=record or {}
    if not isinstance(parsed,dict): return {'status':'missing_structured_answer'}
    mutation=record.get('mutation')
    if not isinstance(mutation,str): return {'status':'missing_expected_mutation'}
    if raw.get('branch')=='field' or ',' in mutation:
        got=parsed.get('Mutation')
        if not isinstance(got,str) or [p.strip() for p in got.split(',')]!=[p.strip() for p in mutation.split(',')]:
            return {'status':'mutation_mismatch'}
        actual=parsed.get('actual_response'); expected=record.get('fuzz_result')
        if not isinstance(actual,str) or not isinstance(expected,str): return {'status':'missing_response_echo'}
        # A faithful exact echo is required for automatically accepting a verdict.
        if ' '.join(actual.split())!=' '.join(expected.split()): return {'status':'response_echo_mismatch'}
        return {'status':'matched'}
    if parsed.get('Packet')!=mutation: return {'status':'packet_mismatch'}
    for key,source in [('Input','base_path'),('Output','outputs')]:
        got=parsed.get(key); expected=record.get(source)
        if not isinstance(got,str) or not isinstance(expected,str) or re.sub(r'\s+','',got)!=re.sub(r'\s+','',expected):
            return {'status':'state_sequence_mismatch'}
    return {'status':'matched'}


def observed_context(case):
    """Positive, artifact-backed context only; never a full-session claim."""
    trace=case.get('trace')
    info=case['info']
    result={'configured_method':info['pairing'],'method':'unknown','basis':'configuration_only',
            'target_boundary_rechecked':False,'positive_exchanges':0,
            'verified_prefix_rounds':0,'complete_observation_windows':0,
            'history_complete':False,'projected':trace is not None}
    try:
        if trace is None: return result
        result['reported_complete_observation_windows']=sum(s.get('observation_complete') is True for s in trace['steps'])
        if info['source_kind']!='campaign':
            result['basis']='recorded_packet_names_not_negotiation'
            return result
        from Oracle.adapters.campaign_validation import _host_attribution
        from Oracle.adapters.campaign_timeline import exchanges
        from Oracle.adapters.campaign_timeline_eval import contexts
        if not _host_attribution(case['campaign_report'],trace):
            result['basis']='campaign_identity_unverified';return result
        journal=trace['metadata'].get('oracle_timeline_v1')
        if not journal: return result
        pairs,markers,target=exchanges(journal)
        result['positive_exchanges']=len(pairs)
        result['target_boundary_rechecked']=bool(target is not None and contexts(trace,21))
        # R022's producer verifies the actual prefix journal, distinct rounds and
        # strict host f4 checkpoints. This does not certify the later mutation.
        if contexts(trace,22):
            result.update(method='sc_passkey_prefix',basis='verified_prefix_round_evidence',verified_prefix_rounds=len(markers))
        return result
    except (KeyError,TypeError,ValueError,AttributeError,IndexError):
        result.update(method='unknown',basis='inconsistent_context_evidence',target_boundary_rechecked=False,verified_prefix_rounds=0,history_complete=False)
        return result
