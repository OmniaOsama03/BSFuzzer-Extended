"""Check Stage 4.7 registry and unchanged rules; report unsupported evidence."""
import argparse
import json
from pathlib import Path
from srcs.Oracle.adapters.campaign_validation import _contract_map, _timeline_contract_map, contract_digest
from srcs.Oracle.rules import load_rules
from scripts.review_stage46_oracle import audit as audit_stage46

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'rules/reviewed'


def audit(show_remaining=False):
    audit_stage46()
    old = _contract_map(reviewed=True)
    new = _timeline_contract_map()
    drafts = {p.stem: json.loads(p.read_text()) for p in (BASE / 'proposed').glob('*.json')}
    if set(old) & set(new) or not (set(old) | set(new)) <= set(drafts):
        raise ValueError('timeline registry overlaps or references an unknown rule')
    remaining = set(drafts) - set(old) - set(new)
    inventory = json.loads((BASE / 'campaign_evidence_inventory.json').read_text())['rules']
    if not remaining <= {r['rule_id'] for r in inventory}:
        raise ValueError('missing inventory entries')
    approved = load_rules(ROOT / 'rules/approved')
    if approved.rejected:
        raise ValueError('approval directory contains rejected rules')
    freeze = BASE / 'approval_manifest.json'
    if freeze.exists():
        manifest = json.loads(freeze.read_text())
        if ({r['rule_id'] for r in approved.admitted} != set(drafts) or
                approved.ruleset['sha256'] != manifest['ruleset_sha256'] or
                any(contract_digest(r) != contract_digest(drafts[r['rule_id']]) for r in approved.admitted)):
            raise ValueError('approved rules differ from frozen reviewed collection')
    elif approved.admitted:
        raise ValueError('approved rules present without freeze manifest')
    report = {'executable_rules': len(drafts), 'approved_rules': len(approved.admitted),
              'previous_contracts': len(old), 'additional_limited_timeline_contracts': len(new),
              'additional_target_capable_contracts': len(new)-2, 'additional_reference_only_contracts': 2,
              'contracts_with_timeline_enabled': len(old)+len(new), 'without_contracts': len(remaining),
              'hardware_verified': False, 'complete_history_established': False, 'llm_calls': 0}
    if show_remaining:
        report['remaining_rules'] = [{k: r[k] for k in ('rule_id','minimum_evidence','evidence_groups','remaining_evidence_note')} for r in inventory if r['rule_id'] in remaining]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--show-remaining', action='store_true')
    try:
        print(json.dumps(audit(parser.parse_args().show_remaining), indent=2, sort_keys=True))
        print('GATE: LIMITED TIMELINE CONTRACT INTEGRITY PASS / HARDWARE VALIDATION PENDING')
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('STOP: '+str(exc))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
