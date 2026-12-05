"""Paired execution. Labels are intentionally not accepted by this module."""
from collections import Counter
from datetime import datetime, timezone
import importlib.metadata
import json
import math
from pathlib import Path
import re
import subprocess
import time

from Oracle.adapters.campaign_validation import validate_case
from Oracle.evaluator import evaluate
from .scope_audit import common_trace, candidates, output_identity, observed_context
from BSFuzz.srcs.Bug_Verification import Validation
from .inputs import (ROOT, digest, file_hash, require, load_json, read_rows, write_json,
                     write_rows, index_rows, frozen_rules, load_cases)

VERDICTS = ('PASS', 'FAIL', 'INCONCLUSIVE', 'NOT_APPLICABLE', 'ERROR')
EVIDENCE_CLASSES = ('common_reviewed', 'asymmetric', 'unverified')


def reference(case, field_rules, state_rules):
    record = case['llm_record']
    if record is None or Validation.classify_record(record) not in ('field','state'):
        return {'status':'unavailable','reference':None,'sha256':None}
    branch = Validation.classify_record(record)
    refs, missing = Validation.get_reference_rule(record, branch, str(field_rules), str(state_rules))
    return {'status':'missing_reference_rule' if missing else 'available',
            'reference':refs,'sha256':digest(refs)}


def _scope_template(case, ref):
    return {'case_id':case['info']['case_id'], 'trace_sha256':case['info']['trace_sha256'],
            'reference_sha256':ref['sha256'], 'decision':'pending', 'objective_id':'',
            'objective':'', 'rule_ids':[], 'evidence_class':'unverified',
            'reviewer':'', 'rationale':''}


def prepare(config, field_rules, state_rules, out):
    rules, ruleset, contracts = frozen_rules()
    cases = load_cases(config)
    references = [reference(c,field_rules,state_rules) for c in cases]
    make_output(out)
    inventory = [dict(c['info'], llm_reference=r, llm_input_available=c['llm_record'] is not None,
                      mutation=(c['trace'] or {}).get('mutation')) for c,r in zip(cases,references)]
    write_rows(out/'inventory.jsonl',inventory)
    write_rows(out/'scope_candidates.jsonl',[candidates(c,r,rules,contracts) for c,r in zip(cases,references)])
    write_rows(out/'scope_template.jsonl',[_scope_template(c,r) for c,r in zip(cases,references)])
    write_json(out/'prepare_summary.json',{'format':'paired-inventory-1','case_count':len(cases),
               'counts_by_pairing':dict(Counter(c['info']['pairing'] for c in cases)),
               'counts_by_branch':dict(Counter(c['info']['branch'] for c in cases)),
               'approved_rules':len(rules),'contract_count':len(contracts),'ruleset':ruleset,
               'reference_files':{'field':file_hash(field_rules),'state':file_hash(state_rules)},
               'inputs_sha256':digest([c['info'] for c in cases]),'llm_calls':0})
    return inventory


def make_output(out):
    out = Path(out).resolve()
    require(out != ROOT and ROOT not in out.parents,'output must be outside repository')
    out.mkdir(parents=True,exist_ok=False,mode=0o700)


def load_scopes(path, cases, references, rules, final):
    if path is None:
        require(not final,'held-out execution requires reviewed scope file')
        return {c['info']['case_id']:_scope_template(c,r) for c,r in zip(cases,references)}
    scopes = index_rows([r for _,r in read_rows(path)],'scope file')
    require(set(scopes)=={c['info']['case_id'] for c in cases},'scope file must cover every input case exactly once')
    objectives = {}
    for c,ref in zip(cases,references):
        i = c['info']; s = scopes[i['case_id']]
        require(set(s)==set(_scope_template(c,ref)), 'unexpected scope fields (labels must be separate)')
        require(s['trace_sha256']==i['trace_sha256'] and s['reference_sha256']==ref['sha256'],
                'scope trace/reference hash mismatch: '+i['case_id'])
        require(s['decision'] in ('include','exclude','pending') and s['evidence_class'] in EVIDENCE_CLASSES,
                'invalid scope decision/evidence class')
        ids = s['rule_ids']
        require(isinstance(ids,list) and all(isinstance(k,str) and k in rules for k in ids) and len(ids)==len(set(ids)),
                'scope contains unknown/duplicate rule')
        if s['decision']!='pending':
            require(all(isinstance(s[k],str) and s[k].strip() for k in ('reviewer','rationale')),'scope review metadata missing')
        if s['decision']=='include':
            require(ids and all(isinstance(s[k],str) and s[k].strip() for k in ('objective','objective_id')),
                    'included scope must define equivalent target objective and nonempty rules')
            require(i['branch'] in ('field','state'), 'included scope must have field/state mutation objective')
            require(i['source_kind']!='campaign' or c['trace'] is not None, 'unexecuted campaign case cannot be included')
            # Same ID must refer to identical stated objective/rule set. Scope
            # selection is pre-run and independent of actual verdicts.
            key = (s['objective'],tuple(sorted(ids)))
            require(s['objective_id'] not in objectives or objectives[s['objective_id']]==key,'objective ID reused inconsistently')
            objectives[s['objective_id']]=key
            if s['evidence_class']=='common_reviewed':
                require(c['trace'] is not None and c['llm_record'] is not None and ref['status']=='available',
                        'common evidence requires two usable views and original reference')
                if not i['synthetic']:
                    require(common_trace(c) is not None, 'common evidence projection unavailable: '+i['case_id'])
        require(not final or s['decision']!='pending','pending scope in held-out execution')
    return scopes


def map_llm(raw,branch=None):
    """Map only an unambiguous *response-compliance* judgment. No substring tests.

    State free prose is intentionally abstained on unless a separate blinded
    reviewer maps it. Never grade invalid tester input as a DUT violation.
    """
    status = raw.get('status')
    if status in ('error','execution_error'):
        return 'ERROR','original validator execution error'
    if status!='parsed':
        return 'INCONCLUSIVE',str(status)
    judgment = raw.get('raw_judgment')
    if not isinstance(judgment,str):
        return 'INCONCLUSIVE','non-string judgment'
    text = ' '.join(judgment.lower().strip().rstrip('.').split())
    correct = {'correct','pass','compliant','the device response is correct','the device response is compliant',
               'the response is correct','the response is compliant','the device behaved correctly'}
    incorrect = {'incorrect','fail','non-compliant','noncompliant','the device response is incorrect',
                 'the device response is non-compliant','the response is incorrect','the response is non-compliant',
                 'the device behaved incorrectly'}
    if (branch or raw.get('branch'))=='state' and text in {'correct','incorrect','pass','fail','compliant','non-compliant','noncompliant'}:
        return 'INCONCLUSIVE','state conclusion does not distinguish input validity from response compliance'
    if text in correct:
        return 'PASS','explicit response compliance judgment'
    if text in incorrect:
        return 'FAIL','explicit response noncompliance judgment'
    return 'INCONCLUSIVE','ambiguous/free-text judgment; optional blinded mapping'


def empty_observation(case):
    record = case['llm_record'] or {}
    if case['info']['branch']=='field':
        text = record.get('fuzz_result')
        # Original field prompt doesn't consume base_path or outputs.
        return isinstance(text,str) and (text.strip().lower()=='empty' or
                re.match(r'^\s*Total response packets number:\s*0\b',text,re.I) is not None)
    return bool(re.search(r'\bempty\b',str(record.get('outputs','')),re.I))


def unproven_absence(case):
    if not empty_observation(case):
        return False
    trace = case['trace']
    if trace is None:
        return True
    steps = trace['steps']
    if case['info']['branch']=='field':
        index = (trace.get('mutation') or {}).get('step')
        steps = [s for s in steps if s['index']==index]
        return not steps or not all(s['observation_complete'] for s in steps)
    empty_steps = [s for s in steps if not s['received']]
    return not empty_steps or not all(s['observation_complete'] for s in empty_steps)


def aggregate_oracle(report, scope):
    """Do not use whole-session aggregate, unrelated rules or prefix diagnostics."""
    if report.get('errors') and not report.get('rule_results'):
        return 'ERROR','oracle rejected input/evaluation'
    ids = scope['rule_ids'] if scope['decision']=='include' else []
    if not ids:
        return 'INCONCLUSIVE','no predeclared target objective'
    index = {r['rule_id']:r for r in report.get('rule_results',[])}
    results = [index.get(k,{}) for k in ids]
    vals = [r.get('verdict','INCONCLUSIVE') for r in results]
    if 'FAIL' in vals:
        return 'FAIL','at least one selected target obligation violated'
    if any(r.get('errors') or any(o.get('errors') for o in r.get('occurrences',[])) for r in results):
        return 'ERROR','target rule evaluation error'
    if 'INCONCLUSIVE' in vals or any(v not in VERDICTS for v in vals):
        return 'INCONCLUSIVE','selected obligations insufficiently evidenced'
    if vals and all(v=='NOT_APPLICABLE' for v in vals):
        return 'NOT_APPLICABLE','all selected obligations inapplicable'
    if 'PASS' in vals and all(v in ('PASS','NOT_APPLICABLE') for v in vals):
        return 'PASS','all applicable selected obligations satisfied'
    return 'INCONCLUSIVE','no definitive target verdict'


def _oracle(case, rules, ruleset, contracts):
    if case['trace'] is None:
        return {'rule_results':[],'errors':[],'unavailable':'no evaluable projection'}
    if case['info']['source_kind']=='campaign':
        return validate_case(case['campaign_report'],case['trace'],list(rules.values()),contracts,False)
    evidence_type = 'synthetic' if case['info']['synthetic'] else 'recorded'
    return evaluate(case['trace'],list(rules.values()),evidence_type=evidence_type,ruleset=ruleset)


def _usage(raw):
    usage = raw.get('usage') or {}
    fields = ('prompt_tokens','completion_tokens','total_tokens','successful_requests')
    counts = {k:usage.get(k) if type(usage.get(k)) is int and usage[k]>=0 else None for k in fields}
    if raw.get('status') in ('missing_reference_rule','unclassified_record','no_legacy_view'):
        counts={k:0 for k in fields}
        provenance='no_model_call_path'
    else:
        provenance=raw.get('usage_provenance','not_available')
    return dict(counts,provenance=provenance,
                completeness=raw.get('usage_completeness','not_verified'),total_api_cost_usd=None)


def _code_metadata(field_rules,state_rules):
    files = [ROOT/'srcs/Bug_Verification/Validation.py', ROOT/'srcs/prompt/SemFieldRspValidation.py',
             ROOT/'srcs/prompt/SemStateRspValidation.py', ROOT/'config/semresult_config.json']
    files.extend(sorted((ROOT/'srcs/Oracle').rglob('*.py')))
    files.extend(sorted((ROOT/'srcs/Comparison').glob('*.py')))
    files.append(ROOT/'scripts/paired_validation.py')
    conf = Validation.config
    indexes = {}
    for name,path in conf['faiss_index_path'].items():
        indexes[name]={p:file_hash(Path(path)/p) if (Path(path)/p).is_file() else None for p in ('index.faiss','index.pkl')}
    dependencies = {}
    for package in ('langchain-classic','langchain-openai','langchain-community','faiss-cpu','numpy'):
        try: dependencies[package]=importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError: dependencies[package]=None
    try:
        revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
        dirty=bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip())
    except (OSError,subprocess.CalledProcessError): revision,dirty=None,None
    return {'files':{str(p.relative_to(ROOT)):file_hash(p) for p in files},
            'reference_files':{'field':file_hash(field_rules),'state':file_hash(state_rules)},
            'specification_scope_sha256':file_hash(ROOT/'rules/reviewed/specification_scope.json'),
            'llm_config':conf['llm'],'faiss_indexes':indexes,'dependencies':dependencies,
            'git_commit':revision,'git_dirty':dirty}


def development_gate(cases, paths):
    final=any(c['info']['partition']=='heldout' for c in cases)
    require(not final or paths,'held-out run requires prior development inventory file(s)')
    seen=set(); locations=set(); hashes={}
    for path in paths or []:
        for _,r in read_rows(path):
            require(r.get('partition')=='development' and isinstance(r.get('raw_identity_sha256'),str),
                    'development inventory must contain development case identities')
            seen.add(r['raw_identity_sha256'])
            locations.add((r['source_path'],r['source_number']))
        hashes[str(Path(path).resolve())]=file_hash(path)
    for c in cases:
        i=c['info']
        if i['partition']=='heldout':
            require(i['raw_identity_sha256'] not in seen and (i['source_path'],i['source_number']) not in locations,
                    'held-out case overlaps supplied development inventory: '+i['case_id'])
    return hashes


def label_template(case,scope):
    i=case['info']
    return {'case_id':i['case_id'],'trace_sha256':i['trace_sha256'],'scope_sha256':digest(scope),
            'label':'UNRESOLVED','reviewer':'','spec_reference':'','rationale':'',
            'tester_input_validity':'unknown','confirmed_fault_id':None}


def prepare_labels(config,field_rules,state_rules,scopes_path,out):
    rules,_,_=frozen_rules()
    cases=load_cases(config)
    refs=[reference(c,field_rules,state_rules) for c in cases]
    scopes=load_scopes(scopes_path,cases,refs,rules,True)
    # Separate artifact with no predictions or expected verdicts.
    out=Path(out).resolve()
    require(out!=ROOT and ROOT not in out.parents,'label output must be outside repository')
    write_rows(out,[label_template(c,scopes[c['info']['case_id']]) for c in cases])


def coverage_summary(rows):
    result={}
    groups={'pooled_all':rows}
    for k in ('pairing','configuration','branch'):
        for v in sorted({r['case'][k] for r in rows}):
            groups[k+':'+v]=[r for r in rows if r['case'][k]==v]
    for method in ('just_works','passkey_entry'):
        for branch in ('field','state'):
            groups[f'pairing:{method}/branch:{branch}']=[r for r in rows if r['case']['pairing']==method and r['case']['branch']==branch]
    for name,group in groups.items():
        rule_counts={}
        for row in group:
            for rr in row['oracle']['raw'].get('rule_results',[]):
                rule_counts.setdefault(rr['rule_id'],Counter())[rr['verdict']]+=1
        result[name]={'cases':len(group),'scope_decisions':dict(Counter(r['scope']['decision'] for r in group)),
                      'reviewed_target_count':sum(r['scope']['decision']=='include' for r in group),
                      'definitive_reviewed_target_count':sum(r['scope']['decision']=='include' and r['oracle']['verdict'] in ('PASS','FAIL') for r in group),
                      'target_verdicts':dict(Counter(r['oracle']['verdict'] for r in group)),
                      'cases_with_any_definitive_rule_not_necessarily_target':sum(any(x['verdict'] in ('PASS','FAIL') for x in r['oracle']['raw'].get('rule_results',[])) for r in group),
                      'cases_with_shared_projection':sum(r['oracle'].get('primary_evidence_view')=='common_prompt' or bool((r['oracle'].get('shared_diagnostic') or {}).get('rule_results')) for r in group),
                      'cases_with_any_shared_definitive_rule_not_necessarily_target':sum(any(x['verdict'] in ('PASS','FAIL') for x in (r['oracle']['raw'] if r['oracle'].get('primary_evidence_view')=='common_prompt' else (r['oracle'].get('shared_diagnostic') or {})).get('rule_results',[])) for r in group),
                      'actual_method_evidence':dict(Counter((r.get('observed_context') or {}).get('method','unknown') for r in group)),
                      'llm_output_identity_statuses':dict(Counter(r['llm'].get('output_identity',{}).get('status','unavailable') for r in group)),
                      'per_rule_counts':{k:dict(v) for k,v in sorted(rule_counts.items())}}
    return result


def execute(config, field_rules, state_rules, out, *, scopes_path=None, mode='oracle_only',
            limit=None, k=10, iterations=3, timeout=90, evaluator=None, development_inventories=None):
    """Run all selected cases; only explicit live mode can invoke the real model.

    No labels are loaded. Mock injection is development-only. Every scheduled
    case is accounted for; do not use limit as post-hoc evidence selection.
    """
    require(mode in ('oracle_only','live','mock'),'invalid execution mode')
    require(all(type(v) is int and v>0 for v in (k,iterations,timeout)), 'invalid LLM settings')
    require(mode!='mock' or evaluator is not None,'mock evaluator required')
    require(mode=='mock' or evaluator is None,'mock injection requires explicit mock mode')
    begin = time.perf_counter()
    rules,ruleset,contracts=frozen_rules()
    cases=load_cases(config)
    final=any(c['info']['partition']=='heldout' for c in cases)
    require(not final or mode!='mock','mock predictions cannot enter held-out runs')
    require(not final or all(c['info']['partition']=='heldout' for c in cases),'run development and held-out separately')
    if mode=='live':
        require(type(limit) is int and limit>=len(cases),'live --max-cases must explicitly cover all prepared cases')
    development_hashes=development_gate(cases,development_inventories)
    refs=[reference(c,field_rules,state_rules) for c in cases]
    scopes=load_scopes(scopes_path,cases,refs,rules,final)
    metadata=_code_metadata(field_rules,state_rules)
    model_conf=metadata['llm_config']
    uniform_pricing=(len({model_conf.get(k+'_model') for k in ('field','state','base')})==1 and
                     all(model_conf.get(k+'_model_provider')=='openai' for k in ('field','state','base')))
    make_output(out)
    manifest={'format':'paired-run-1','status':'started','mode':mode,'partition':'heldout' if final else 'development',
              'created_utc':datetime.now(timezone.utc).isoformat(),'inputs_sha256':digest([c['info'] for c in cases]),
              'scopes_sha256':digest(scopes),'source_config_sha256':file_hash(config),'ruleset':ruleset,
              'contract_count':len(contracts),'contract_sha256':digest(contracts),'case_count':len(cases),
              'settings':{'retrieval_k':k,'max_iterations':iterations,'agent_timeout_seconds':timeout,'authorized_case_limit':limit},
              'code':metadata,'setup_latency_ms':(time.perf_counter()-begin)*1000,
              'ground_truth_read':False,'hardware_used':False,'original_validator_modified':False,
              'development_inventory_hashes':development_hashes}
    write_json(out/'run_started.json',manifest)
    cache={}; predictions=[]; mapping_rows=[]; labels=[]
    llm_evaluator=Validation.evaluate_one if mode=='live' else evaluator
    with (out/'predictions.jsonl').open('x',encoding='utf-8') as f:
        for case,ref in zip(cases,refs):
            info=case['info']; scope=scopes[info['case_id']]
            use_common=scope['evidence_class']=='common_reviewed' and not info['synthetic']
            def run_shared():
                shared=common_trace(case)
                return (evaluate(shared,list(rules.values()),evidence_type='recorded',ruleset=ruleset)
                        if shared is not None else {'rule_results':[],'errors':[],'unavailable':'no shared view'})
            start=time.perf_counter()
            try:
                oracle=run_shared() if use_common else _oracle(case,rules,ruleset,contracts)
                ov,oreason=aggregate_oracle(oracle,scope)
                if case['trace'] is None:
                    ov,oreason='INCONCLUSIVE','no projected trace'
            except Exception as exc:
                oracle={'error':f'{type(exc).__name__}: {exc}','rule_results':[]}
                ov,oreason='ERROR','oracle execution exception'
            oracle_ms=(time.perf_counter()-start)*1000
            # Diagnostic evaluation is deliberately excluded from primary latency.
            diagnostic=None
            if not info['synthetic']:
                try:
                    diagnostic=_oracle(case,rules,ruleset,contracts) if use_common else run_shared()
                except Exception as exc:
                    diagnostic={'error':f'{type(exc).__name__}: {exc}','rule_results':[]}
            start=time.perf_counter()
            called=False
            if mode=='oracle_only': raw={'status':'not_run_oracle_only'}
            elif scope['decision']=='exclude': raw={'status':'not_run_excluded_scope'}
            elif case['llm_record'] is None: raw={'status':'no_legacy_view'}
            elif info['branch'] not in ('field','state'): raw={'status':'unclassified_record'}
            else:
                called=True
                try:
                    raw=llm_evaluator(case['llm_record'],info['source_number'],field_rules=str(field_rules),
                        state_rules=str(state_rules),k_value=k,max_iterations=iterations,max_execution_time=timeout,
                        agent_cache=cache,source_id=info['run_id'])
                    require(isinstance(raw,dict),'validator did not return object')
                except Exception as exc:
                    raw={'status':'error','error':f'{type(exc).__name__}: {exc}'}
            llm_ms=(time.perf_counter()-start)*1000 if called else None
            identity=output_identity(raw,case['llm_record']) if mode=='live' and not info['synthetic'] else {'status':'not_required_for_fixture'}
            lv,lreason=map_llm(raw,info['branch'])
            native_lv,native_reason=lv,lreason
            if raw.get('status')=='parsed' and identity['status'] not in ('matched','not_required_for_fixture'):
                lv,lreason='INCONCLUSIVE','response identity not established: '+identity['status']
            absence=empty_observation(case) if use_common else unproven_absence(case)
            guarded='INCONCLUSIVE' if absence and lv in ('PASS','FAIL') else lv
            row={'case':info,'scope':scope,'scope_sha256':digest(scope),'reference_status':ref['status'],
                 'oracle':{'verdict':ov,'reason':oreason,'latency_ms':oracle_ms,'raw':oracle,
                           'primary_evidence_view':'common_prompt' if use_common else 'native_or_rich',
                           'rich_diagnostic':diagnostic if use_common else None,
                           'shared_diagnostic':diagnostic if not use_common else None},
                 'llm':{'verdict':lv,'guarded_verdict':guarded,'reason':lreason,'latency_ms':llm_ms,
                        'native_mapped_verdict':native_lv,'native_mapping_reason':native_reason,
                        'invoked':called,'usage':_usage(raw),'uniform_generation_model_for_cost_estimate':uniform_pricing,'raw':raw,'raw_sha256':digest(raw),
                        'incomplete_empty_observation':absence,'output_identity':identity},
                 'observed_context':observed_context(case),'mode':mode}
            f.write(json.dumps(row,sort_keys=True,allow_nan=False)+'\n');f.flush()
            predictions.append(row)
            if raw.get('status')=='parsed' and lv=='INCONCLUSIVE' and identity['status'] in ('matched','not_required_for_fixture'):
                mapping_rows.append({'case_id':info['case_id'],'raw_sha256':digest(raw),'raw_judgment':raw.get('raw_judgment'),
                                     'raw_output':raw.get('raw_output'),'verdict':'UNRESOLVED','reviewer':'','rationale':''})
            labels.append(label_template(case,scope))
    # Both outputs are recorded before any ground-truth score is possible.
    write_rows(out/'label_template.jsonl',labels)
    write_rows(out/'llm_mapping_template.jsonl',mapping_rows)
    write_json(out/'coverage.json',coverage_summary(predictions))
    write_json(out/'execution_summary.json',{'case_count':len(predictions),'mode':mode,
        'oracle_target_verdicts':dict(Counter(r['oracle']['verdict'] for r in predictions)),
        'llm_native_verdicts':dict(Counter(r['llm']['verdict'] for r in predictions)),
        'oracle_rule_verdicts':dict(Counter(x['verdict'] for r in predictions for x in r['oracle']['raw'].get('rule_results',[]))),
        'scope_decisions':dict(Counter(r['scope']['decision'] for r in predictions)),
        'unproven_empty_observations':sum(r['llm']['incomplete_empty_observation'] for r in predictions),
        'prediction_sha256':file_hash(out/'predictions.jsonl'),'accuracy_computed':False})
    manifest.update(status='completed',finished_utc=datetime.now(timezone.utc).isoformat(),
                    predictions_sha256=file_hash(out/'predictions.jsonl'),wall_latency_ms=(time.perf_counter()-begin)*1000)
    write_json(out/'run_manifest.json',manifest)
    return predictions
