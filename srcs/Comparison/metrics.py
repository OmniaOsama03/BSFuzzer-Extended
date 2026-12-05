"""Independent label join and paired, abstention-aware metrics (stdlib only)."""
from collections import Counter, defaultdict
from datetime import datetime
import csv
import math
from pathlib import Path
import random
import statistics

from .inputs import digest, file_hash, require, load_json, read_rows, write_json, write_rows, index_rows
from .runner import make_output, VERDICTS

LABELS = ('PASS','FAIL','NOT_APPLICABLE','UNRESOLVED')
VIEWS = ('oracle','llm','llm_guarded','llm_automatic')


def fraction(n,d):
    return n/d if d else None


def measure(pairs):
    """FAIL means DUT violation (positive class). Abstentions never count as correct.

    Precision/recall/F1 are on the complete eligible labeled population. False
    positives mean an explicit FAIL on compliant behavior. Missed violations
    include PASS, abstentions, NOT_APPLICABLE and ERROR on violation labels.
    Conditional accuracy is separately reported; not the primary outcome.
    """
    require(all(t in ('PASS','FAIL') and p in VERDICTS for t,p in pairs),'invalid metric verdict')
    matrix={t:{p:0 for p in VERDICTS} for t in ('PASS','FAIL')}
    for truth,pred in pairs: matrix[truth][pred]+=1
    tp,fp=matrix['FAIL']['FAIL'],matrix['PASS']['FAIL']
    tn=matrix['PASS']['PASS']; explicit_fn=matrix['FAIL']['PASS']
    total=len(pairs); positive=sum(matrix['FAIL'].values()); missed=positive-tp
    definitive=tp+fp+tn+explicit_fn
    precision=fraction(tp,tp+fp); recall=fraction(tp,positive)
    f1=fraction(2*tp,2*tp+fp+missed)
    counts=Counter(p for _,p in pairs)
    return {'n':total,'truth_violations':positive,'truth_compliant':total-positive,
            'true_positive':tp,'true_negative':tn,'false_positive':fp,'explicit_false_negative':explicit_fn,
            'missed_violations':missed,'missed_by_abstention_or_error':missed-explicit_fn,
            'accuracy':fraction(tp+tn,total),'conditional_accuracy':fraction(tp+tn,definitive),
            'precision':precision,'recall':recall,'f1':f1,'false_positive_rate':fraction(fp,total-positive),
            'coverage':fraction(definitive,total),'inconclusive_rate':fraction(counts['INCONCLUSIVE'],total),
            'abstention_rate':fraction(counts['INCONCLUSIVE']+counts['NOT_APPLICABLE'],total),
            'error_rate':fraction(counts['ERROR'],total),'not_applicable_rate':fraction(counts['NOT_APPLICABLE'],total),
            'verdict_counts':{p:counts[p] for p in VERDICTS},'confusion_matrix':matrix}


def prediction(row,view):
    if view=='oracle': return row['oracle_verdict']
    if view=='llm': return row['llm_verdict']
    if view=='llm_automatic': return row['llm_automatic_verdict']
    return row['llm_guarded_verdict']


def percentile(values,q):
    values=sorted(values)
    if not values: return None
    idx=(len(values)-1)*q; lo=int(idx); hi=min(lo+1,len(values)-1)
    return values[lo]+(values[hi]-values[lo])*(idx-lo)


def seed_uncertainty(rows, view, repetitions=4000, rng_seed=723):
    """Cluster bootstrap over seeds, retaining all paired rows within each seed.

    Pool counts, not percentages. Repeated seed IDs across configurations stay
    in one cluster to preserve dependence. With fewer than two seeds, no CI.
    """
    clusters=defaultdict(list)
    for r in rows: clusters[r['seed']].append(r)
    keys=sorted(clusters); summaries=[]
    for seed in keys:
        rs=clusters[seed]
        correct=sum(prediction(r,view)==r['label'] for r in rs)
        llm_correct=sum(r['llm_verdict']==r['label'] for r in rs)
        oracle_correct=sum(r['oracle_verdict']==r['label'] for r in rs)
        summaries.append((len(rs),correct,oracle_correct-llm_correct))
    if len(keys)<2:
        return {'seed_count':len(keys),'seeds':keys,'accuracy_ci95':None,'oracle_minus_native_llm_accuracy_ci95':None,
                'method':'seed-cluster bootstrap; insufficient distinct seeds'}
    generator=random.Random(rng_seed); accuracies=[]; differences=[]
    for _ in range(repetitions):
        selected=generator.choices(summaries,k=len(summaries))
        n=sum(s[0] for s in selected)
        accuracies.append(sum(s[1] for s in selected)/n)
        differences.append(sum(s[2] for s in selected)/n)
    return {'seed_count':len(keys),'seeds':keys,'accuracy_ci95':[percentile(accuracies,.025),percentile(accuracies,.975)],
            'oracle_minus_native_llm_accuracy_ci95':[percentile(differences,.025),percentile(differences,.975)],
            'method':'paired seed-cluster percentile bootstrap','resamples':repetitions,'random_seed':rng_seed}


def paired_difference(rows):
    n=len(rows)
    a=sum(r['oracle_verdict']==r['label'] and r['llm_verdict']!=r['label'] for r in rows)
    b=sum(r['oracle_verdict']!=r['label'] and r['llm_verdict']==r['label'] for r in rows)
    return {'n':n,'oracle_only_correct':a,'llm_only_correct':b,'accuracy_difference':fraction(a-b,n)}


def group_metrics(rows):
    eligible=[r for r in rows if r['eligible']]
    labeled=[r for r in eligible if r['label'] in ('PASS','FAIL')]
    common=[r for r in labeled if r['evidence_class']=='common_reviewed']
    both=[r for r in common if r['oracle_verdict'] in ('PASS','FAIL') and r['llm_verdict'] in ('PASS','FAIL')]
    def compare(group):
        return {'metrics':{v:measure([(r['label'],prediction(r,v)) for r in group]) for v in VIEWS},
                'paired':paired_difference(group),'uncertainty':{v:seed_uncertainty(group,v) for v in VIEWS}}
    return {'source_cases':len(rows),'eligible_cases':len(eligible),'labeled_binary_cases':len(labeled),
            'excluded_or_pending_scope':len(rows)-len(eligible),
            'eligible_label_counts':dict(Counter(r['label'] for r in eligible)),
            'scope_counts':dict(Counter(r['scope_decision'] for r in rows)),
            'evidence_classes':dict(Counter(r['evidence_class'] for r in labeled)),
            'all_eligible_labeled':compare(labeled),'common_evidence_labeled':compare(common),
            'common_both_definitive_sensitivity_only':compare(both),
            'native_llm_before_identity_guard_sensitivity_only':measure([(r['label'],r.get('llm_native_mapped_verdict',r['llm_verdict'])) for r in labeled]),
            'common_native_llm_before_identity_guard_sensitivity_only':measure([(r['label'],r.get('llm_native_mapped_verdict',r['llm_verdict'])) for r in common]),
            'tester_input_validity_counts':dict(Counter(r['tester_input_validity'] for r in labeled))}


def load_labels(path,predictions,heldout):
    rows=index_rows([r for _,r in read_rows(path)],'ground truth')
    require(set(rows)==set(predictions),'ground truth must account for every case exactly once (UNRESOLVED allowed)')
    for key,r in rows.items():
        p=predictions[key]
        require(set(r)=={'case_id','trace_sha256','scope_sha256','label','reviewer','spec_reference','rationale',
                        'tester_input_validity','confirmed_fault_id'},'invalid ground-truth columns')
        require(r['trace_sha256']==p['case']['trace_sha256'] and r['scope_sha256']==p['scope_sha256'],
                'ground-truth trace/scope hash mismatch: '+key)
        require(r['label'] in LABELS and r['tester_input_validity'] in ('valid','invalid','unknown'),
                'invalid ground-truth verdict/input validity')
        if r['label']!='UNRESOLVED':
            require(all(isinstance(r[k],str) and r[k].strip() for k in ('reviewer','spec_reference','rationale')),
                    'independent label requires reviewer, reference, rationale')
        fault=r['confirmed_fault_id']
        require(fault is None or (r['label']=='FAIL' and isinstance(fault,str) and fault.strip()),
                'confirmed fault requires violation ground truth and explicit ID')
    return rows


def load_mappings(path,predictions):
    if path is None: return {}
    rows=index_rows([r for _,r in read_rows(path)],'blinded LLM mapping')
    require(set(rows)<=set(predictions),'mapping contains unknown case')
    mapped={}
    for key,r in rows.items():
        p=predictions[key]['llm']
        require(set(r)=={'case_id','raw_sha256','raw_judgment','raw_output','verdict','reviewer','rationale'},
                'invalid mapping columns')
        require(r['raw_sha256']==p['raw_sha256'] and r['raw_judgment']==p['raw'].get('raw_judgment') and
                r['raw_output']==p['raw'].get('raw_output'),'mapping raw output mismatch')
        require(p['raw'].get('status')=='parsed' and p['verdict']=='INCONCLUSIVE',
                'mapping cannot overwrite definitive verdict or error')
        require(p.get('output_identity',{}).get('status') in (None,'matched','not_required_for_fixture'),
                'mapping cannot repair an unbound response')
        require(r['verdict'] in ('PASS','FAIL','UNRESOLVED'),'invalid mapping verdict')
        if r['verdict']!='UNRESOLVED':
            require(all(isinstance(r[k],str) and r[k].strip() for k in ('reviewer','rationale')),'blinded mapping metadata required')
            mapped[key]=r['verdict']
    return mapped


def latency_summary(values):
    values=[v for v in values if type(v) in (float,int) and math.isfinite(v) and v>=0]
    return {'measured_count':len(values),'total_ms':sum(values) if values else None,
            'mean_ms':statistics.mean(values) if values else None,
            'median_ms':statistics.median(values) if values else None,'p95_ms':percentile(values,.95)}


def rates(path):
    if path is None: return None
    data=load_json(path)
    require(data.get('format')=='paired-price-table-1' and all(isinstance(data.get(k),str) and data[k].strip() for k in ('as_of','source')),
            'price table needs format, as_of and source')
    require(isinstance(data.get('models'),dict),'price table needs model rates')
    for value in data['models'].values():
        require(set(value)=={'input_usd_per_million','output_usd_per_million'} and all(type(v) in (int,float) and math.isfinite(v) and v>=0 for v in value.values()),
                'invalid price rates')
    return data


def measured_cost(row,table):
    # Only an estimate for reported tokens; nested models, embedding calls and
    # failed requests are not captured reliably by the original callback.
    if table is None or row['mode']!='live' or row['llm'].get('uniform_generation_model_for_cost_estimate') is not True: return None
    raw=row['llm']['raw']; usage=row['llm']['usage']
    model=raw.get('model'); prices=table['models'].get(model)
    if prices is None or usage['prompt_tokens'] is None or usage['completion_tokens'] is None: return None
    return (usage['prompt_tokens']*prices['input_usd_per_million']+usage['completion_tokens']*prices['output_usd_per_million'])/1_000_000


def efficiency(rows,table):
    calls=[r for r in rows if r['llm']['invoked']]
    result={'n':len(rows),'oracle_latency':latency_summary([r['oracle']['latency_ms'] for r in rows]),
            'llm_latency':latency_summary([r['llm']['latency_ms'] for r in calls]),
            'original_validator_invocations':len(calls),'oracle_api_calls':0,'oracle_api_cost_usd':0,
            'total_llm_api_cost_usd':None,'usage_scope':'original callback reported successful requests/tokens; nested and embedding usage not certified complete',
            'llm_usage':{}}
    for key in ('prompt_tokens','completion_tokens','total_tokens','successful_requests'):
        known=[r['llm']['usage'][key] for r in calls if r['llm']['usage'][key] is not None]
        result['llm_usage'][key]={'reported_sum':sum(known) if known else None,'known_invocations':len(known),'unknown_invocations':len(calls)-len(known)}
    costs=[c for r in calls if (c:=measured_cost(r,table)) is not None]
    result['reported_token_cost_estimate_usd']=sum(costs) if costs else None
    result['cost_estimated_invocations']=len(costs)
    transport=[r['llm']['raw'].get('pilot_transport_usage') for r in calls]
    verified=[t for t in transport if t and t.get('accounting_reconciled') is True]
    result['transport_accounting']={'invocations_reconciled':len(verified),'invocations':len(calls),
        'observed_requests':sum(t['observed_requests'] for t in transport if t) if any(transport) else None,
        'observed_embedding_requests':sum(t['embedding_requests'] for t in transport if t) if any(transport) else None,
        'observed_total_tokens':sum(t['reported_total_tokens'] for t in transport if t) if any(transport) else None}
    transport_costs=[t.get('observed_token_cost_usd') for t in verified]
    result['audited_token_cost_estimate_usd']=None
    if calls and len(verified)==len(calls) and all(v is not None for v in transport_costs):
        result['audited_token_cost_estimate_usd']=sum(transport_costs)
    result['transport_accounting']['cost_is_estimate_not_bill']=True
    return result


def fault_counts(rows):
    """Only external confirmed IDs deduplicate. No rule failure creates a fault ID."""
    confirmed=[r for r in rows if r['eligible'] and r['label']=='FAIL' and r['confirmed_fault_id']]
    ids={r['confirmed_fault_id'] for r in confirmed}
    result={'confirmed_fault_ids':sorted(ids),'confirmed_fault_count':len(ids),'by_validator':{}}
    for v in VIEWS:
        detected=[r for r in confirmed if prediction(r,v)=='FAIL']
        first={}
        for row in detected:
            key=(row['run_id'],row['confirmed_fault_id'])
            if key not in first or row['source_number']<first[key]['source_number']:
                first[key]={k:row[k] for k in ('run_id','confirmed_fault_id','source_number','case_id','observed_time','elapsed_from_first_observation_s')}
        ordered=sorted(first.values(),key=lambda r:(r['run_id'],r['source_number']))
        per_run=Counter()
        for event in ordered:
            per_run[event['run_id']]+=1
            event['cumulative_confirmed_faults_in_run']=per_run[event['run_id']]
        result['by_validator'][v]={'detected_confirmed_fault_count':len({r['confirmed_fault_id'] for r in detected}),
             'detected_confirmed_fault_ids':sorted({r['confirmed_fault_id'] for r in detected}),
             'first_detection_per_run':ordered}
    return result


def score(run_dir,labels_path,out,*,mappings_path=None,price_path=None):
    run_dir=Path(run_dir); out=Path(out)
    manifest=load_json(run_dir/'run_manifest.json')
    require(manifest['format']=='paired-run-1' and manifest['status']=='completed','run incomplete')
    require(manifest['predictions_sha256']==file_hash(run_dir/'predictions.jsonl'),'prediction file hash mismatch')
    raw=[r for _,r in read_rows(run_dir/'predictions.jsonl')]
    predictions=index_rows([dict(r,case_id=r['case']['case_id']) for r in raw],'predictions')
    require(len(raw)==manifest['case_count'] and digest([r['case'] for r in raw])==manifest['inputs_sha256'],
            'prediction inventory mismatch')
    require(digest({r['case']['case_id']:r['scope'] for r in raw})==manifest['scopes_sha256'],'scope manifest mismatch')
    for r in raw:
        require(r['scope_sha256']==digest(r['scope']) and r['llm']['raw_sha256']==digest(r['llm']['raw']) and
                r['mode']==manifest['mode'],'raw judgment/scope/mode mismatch')
    heldout=manifest['partition']=='heldout'
    require(manifest['mode'] in ('live','mock') and (not heldout or manifest['mode']=='live'),
            'accuracy requires paired execution; held-out runs cannot be oracle-only/mock')
    if heldout:
        require(all(r['scope']['evidence_class']!='common_reviewed' or r['oracle'].get('primary_evidence_view')=='common_prompt' for r in raw),
                'held-out common comparison requires corrected shared projection; regenerate predictions')
    labels=load_labels(labels_path,predictions,heldout)
    mappings=load_mappings(mappings_path,predictions); table=rates(price_path)
    joined=[]
    for r in raw:
        c=r['case']; key=c['case_id']; label=labels[key]
        llm=mappings.get(key,r['llm']['verdict'])
        guarded='INCONCLUSIVE' if r['llm']['incomplete_empty_observation'] and llm in ('PASS','FAIL') else llm
        joined.append(dict(c,scope_decision=r['scope']['decision'],eligible=r['scope']['decision']=='include',
              objective_id=r['scope']['objective_id'],evidence_class=r['scope']['evidence_class'],label=label['label'],
              tester_input_validity=label['tester_input_validity'],confirmed_fault_id=label['confirmed_fault_id'],
              oracle_verdict=r['oracle']['verdict'],llm_verdict=llm,llm_guarded_verdict=guarded,
              llm_automatic_verdict=r['llm']['verdict'],llm_blind_mapping=key in mappings,
              llm_native_mapped_verdict=r['llm'].get('native_mapped_verdict',r['llm']['verdict']),
              oracle_latency_ms=r['oracle']['latency_ms'],llm_latency_ms=r['llm']['latency_ms']))
    groups={'pooled_all':joined,
            'pooled_standalone_just_works_and_passkey':[r for r in joined if r['configuration']!='mixed']}
    for key in ('pairing','configuration','branch','source_kind','objective_id','tester_input_validity'):
        for value in sorted({r[key] for r in joined}):
            groups[f'{key}:{value}']=[r for r in joined if r[key]==value]
    for method in ('just_works','passkey_entry'):
        for branch in ('field','state'):
            groups[f'pairing:{method}/branch:{branch}']=[r for r in joined if r['pairing']==method and r['branch']==branch]
    for method in ('just_works','passkey_entry'):
        for branch in ('field','state'):
            groups[f'configuration:mixed/pairing:{method}/branch:{branch}']=[r for r in joined if r['configuration']=='mixed' and r['pairing']==method and r['branch']==branch]
    for config in ('just_works','passkey_entry','mixed'):
        for branch in ('field','state'):
            groups[f'configuration:{config}/branch:{branch}']=[r for r in joined if r['configuration']==config and r['branch']==branch]
    metrics={}
    for name,group in groups.items():
        keys={r['case_id'] for r in group}
        eligible_keys={r['case_id'] for r in group if r['eligible'] and r['label'] in ('PASS','FAIL')}
        common_keys={r['case_id'] for r in group if r['case_id'] in eligible_keys and r['evidence_class']=='common_reviewed'}
        metrics[name]=dict(group_metrics(group),efficiency=efficiency([r for r in raw if r['case']['case_id'] in keys],table),
                           efficiency_eligible_labeled=efficiency([r for r in raw if r['case']['case_id'] in eligible_keys],table),
                           efficiency_common_evidence=efficiency([r for r in raw if r['case']['case_id'] in common_keys],table),
                           faults=fault_counts(group))
    by_seed=[]
    for config in sorted({r['configuration'] for r in joined}):
        for seed in sorted({r['seed'] for r in joined if r['configuration']==config}):
            subset=[r for r in joined if r['configuration']==config and r['seed']==seed and r['eligible'] and r['label'] in ('PASS','FAIL')]
            by_seed.append({'configuration':config,'seed':seed,'n':len(subset),
                            **{v+'_accuracy':measure([(r['label'],prediction(r,v)) for r in subset])['accuracy'] for v in VIEWS}})
    seed_counts={c:sorted({r['seed'] for r in joined if r['configuration']==c and r['eligible'] and r['label'] in ('PASS','FAIL')}) for c in sorted({r['configuration'] for r in joined})}
    report={'format':'paired-score-1','partition':manifest['partition'],'mode':manifest['mode'],
            'synthetic_or_development_only':not heldout,'run_manifest_sha256':file_hash(run_dir/'run_manifest.json'),
            'predictions_sha256':manifest['predictions_sha256'],'labels_sha256':file_hash(labels_path),
            'llm_mappings_sha256':file_hash(mappings_path) if mappings_path else None,
            'price_table':table,'price_table_sha256':file_hash(price_path) if price_path else None,
            'primary_metric':'accuracy on predeclared common-evidence eligible independently binary-labeled cases; abstentions/errors count incorrect; if none exist no matched comparison is established',
            'secondary_metric':'all eligible binary-labeled cases, including asymmetric evidence, as operational evaluation; not an isolated validator comparison',
            'common_evidence_binary_label_count':metrics['pooled_all']['common_evidence_labeled']['paired']['n'],
            'matched_comparison_has_labeled_cases':bool(metrics['pooled_all']['common_evidence_labeled']['paired']['n']),
            'common_evidence_warning':'New runs use a shared prompt-observation projection for real common-reviewed scopes. Objective equivalence still requires researcher review. Older runs do not establish this projection; report separately from asymmetric cases.',
            'fault_confirmation_warning':'Confirmed IDs are supplied by independent reviewer; counts are not automatic vulnerability claims.',
            'seed_ids_with_binary_labels':seed_counts,'five_seeds_per_present_configuration':all(len(v)==5 for v in seed_counts.values()),
            'same_fixed_seeds_across_present_configurations':len({tuple(v) for v in seed_counts.values()})==1,
            'matches_stage3312_fixed_seeds':all(v==[72311,72322,72333,72344,72355] for v in seed_counts.values()),
            'discovery_time_basis':'elapsed from first recorded observation of each source run; null when not available or nonmonotonic; not a campaign-start clock',
            'groups':metrics,'per_seed':by_seed,'scope_accounting':dict(Counter(r['scope_decision'] for r in joined)),
            'unresolved_eligible_labels':sum(r['eligible'] and r['label']=='UNRESOLVED' for r in joined),
            'external_blind_llm_mappings':len(mappings),'full_usage_certified':False}
    make_output(out)
    write_json(out/'metrics.json',report)
    write_rows(out/'joined.jsonl',joined)
    with (out/'metrics.csv').open('x',newline='',encoding='utf-8') as f:
        fields=['group','population','validator','n','accuracy','conditional_accuracy','precision','recall','f1','false_positive','missed_violations','coverage','inconclusive_rate','abstention_rate','error_rate','accuracy_ci95_low','accuracy_ci95_high']
        writer=csv.DictWriter(f,fieldnames=fields); writer.writeheader()
        for name,g in metrics.items():
            for population in ('all_eligible_labeled','common_evidence_labeled','common_both_definitive_sensitivity_only'):
                for view,m in g[population]['metrics'].items():
                    ci=g[population]['uncertainty'][view]['accuracy_ci95'] or [None,None]
                    writer.writerow(dict({k:m[k] for k in fields if k in m},group=name,population=population,validator=view,accuracy_ci95_low=ci[0],accuracy_ci95_high=ci[1]))
    with (out/'per_seed.csv').open('x',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=['configuration','seed','n']+[v+'_accuracy' for v in VIEWS]);writer.writeheader();writer.writerows(by_seed)
    return report
