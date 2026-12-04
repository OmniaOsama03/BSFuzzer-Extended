"""Audit corrected rule integrity, evidence support and approval status offline."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from srcs.Oracle.adapters.campaign_validation import _contract_map, _rule_facts, contract_digest
from srcs.Oracle.scoped_facts import KNOWN, ABSENCE_VALUES
from srcs.Oracle.schema import validate_rule
from srcs.Oracle.rules import load_rules

ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'rules/reviewed'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def need(condition,message):
    if not condition:raise ValueError(message)


def audit():
    review=json.loads((BASE/'independent_rule_review.json').read_text())
    entries={r['rule_id']:r for r in review['rules']}
    rejected={rid for rid,r in entries.items() if r['semantic_disposition']=='REJECTED'}
    files={p.stem:p for p in (BASE/'proposed').glob('*.json')}
    need(len(entries)==102 and rejected=={'RULE-R1-008','RULE-R1-027'},'review identity mismatch')
    need(set(files)==set(entries)-rejected,'incorrect revised rule identity set')
    for relative,digest in review['scope']['pdf_sha256'].items():
        need(sha(ROOT/relative)==digest,'specification PDF changed: '+relative)
    contracts=_contract_map(reviewed=True)
    dictionary=json.loads((BASE/'fact_dictionary.json').read_text())['facts']
    inventory=json.loads((BASE/'campaign_evidence_inventory.json').read_text())
    inventory_by_id={i['rule_id']:i for i in inventory['rules']}
    need(len(inventory_by_id)==102 and set(inventory_by_id)==set(entries),'inventory identity mismatch')
    names=set()
    for rid,path in sorted(files.items()):
        rule=json.loads(path.read_text())
        need(not validate_rule(rule),'invalid rule '+rid)
        need(rule['rule_id']==rid and rule['status']=='pending_review' and not rule['review']['history'],'unexpected draft approval '+rid)
        original=ROOT/'rules/round3/proposed'/path.name
        # Prior JSON files may have CRLF on another checkout. Compare semantic
        # content after line-ending normalization to the original review hash.
        expected=rule['provenance']['independent_ai_review']['original_sha256']
        raw=original.read_bytes(); lf=raw.replace(b'\r\n',b'\n')
        need(expected in {hashlib.sha256(raw).hexdigest(),hashlib.sha256(lf).hexdigest(),hashlib.sha256(lf.replace(b'\n',b'\r\n')).hexdigest()},'historical original changed '+rid)
        previous=json.loads(raw)
        need(all(rule['spec'][key]==previous['spec'][key] for key in ('version','volume_part','clause','source','text','page')),'original citation changed '+rid)
        need(rule['spec']['quote_page']==entries[rid]['specification']['quote_page_verified'],'quote page mismatch '+rid)
        needed=set(_rule_facts(rule)) & KNOWN
        names.update(needed)
        for name in needed:
            item=dictionary.get(name)
            need(item is not None and rid in item['rule_ids'] and item['definition'],'missing fact definition '+name)
            need(item['absence_requires_scope_complete']==(name in ABSENCE_VALUES),'absence dictionary mismatch '+name)
        if rid in contracts:
            need(contract_digest(rule)==contracts[rid]['rule_sha256'],'contract digest mismatch '+rid)
        need(inventory_by_id[rid]['campaign_contract']==contracts.get(rid),'inventory contract mismatch '+rid)
    need(set(dictionary)==names,'dictionary references inactive or missing facts')
    loaded=load_rules(BASE/'proposed')
    need(not loaded.admitted and len(loaded.rejected)==100,'draft approval gate failed')
    return {'original_reviewed':len(entries),'rejected_excluded':len(rejected),'corrected_collection':len(files),
            'claude_corrected_rule_files_integrated':sum(r['corrected_rule_file'] is not None for r in entries.values()),
            'fact_definitions':len(dictionary),'campaign_evidence_contracts':len(contracts),
            'without_campaign_contracts':len(files)-len(contracts),'human_approved':0,
            'hardware_certified':False,'llm_calls':0,
            'limitations':'Source/logic integrity audit and scoped campaign support only; no human approval or complete hardware history.'}


def main():
    try:
        print(json.dumps(audit(),indent=2,sort_keys=True))
        print('GATE: REVIEWED DRAFT INTEGRITY PASS / HUMAN APPROVAL AND HARDWARE VALIDATION PENDING')
        return 0
    except (ValueError,KeyError,OSError,TypeError) as exc:
        print('STOP: '+str(exc),file=sys.stderr)
        return 2

if __name__=='__main__':sys.exit(main())
