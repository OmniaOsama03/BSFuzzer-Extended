"""Audit the fixed 102-rule collection against actual capture capabilities.

No rule is approved, no missing evidence is fabricated, and no hardware claim
is made. The inventory is a conservative scope decision, not ground truth.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from srcs.Oracle.adapters.campaign_validation import _contract_map, _rule_facts, contract_digest

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / 'rules/campaign_evidence_inventory.json'
RULES = ROOT / 'rules/round3/proposed'

# Each unsupported rule has been assigned one primary blocker after inspecting
# its executable preconditions and verdict conditions. Some have additional
# blockers; referenced_facts exposes the complete syntactic dependency list.
GROUPS = {
    'actual_configuration_or_negotiation': (
        (2,3,15,16,17,18,22,73,74,86,87,88,89,90,91),
        'Independent DUT capability, security policy or actually selected/used method or key size is missing. '
        'The configured scenario and values expected from the feature exchange are not actual DUT behavior.'),
    'logical_history_or_actual_state': (
        (4,5,6,7,9,21,24,25,31,44,63,64),
        'Needs independently established same-procedure events, role/context, actual receipt, '
        'logical round identity or active state. Current partial host RX windows and host TX attempts cannot establish these.'),
    'independent_failure_trigger': (
        (8,20,32,34,97),
        'Needs evidence the DUT received the triggering input and that the specific independent error '
        'condition and exceptions apply. A mutation label or rejection reason alone cannot establish the trigger.'),
    'internal_crypto_or_key_use': (
        (19,26,28,29,30,93,94,95,96,98,101,102),
        'Needs independent reference cryptography, actual DUT generation/key-use facts or secret-bearing evidence '
        'not retained by the current capture policy. Host calculations alone are not DUT observations.'),
    'timer_or_repeated_attempt_policy': (
        (35,36,37,38,39,40,41,42,43),
        'Needs DUT timer lifecycle, actual timeout and/or claimant-specific retry policy/history. '
        'Host receive deadlines are not SMP timers.'),
    'security_request_or_user_action': (
        (23,27,45,46,47,92),
        'Needs independently observed DUT security checks, user actions, notifications, '
        'or internal authentication processing; absence is not established by these host logs.'),
    'decrypted_key_distribution_or_key_properties': (
        (50,51,52,53,54,55,56,57,58,59,60,61,62,99),
        'Needs actual negotiated key properties, authenticated decryption, complete distribution/reconnection '
        'history and/or identity evidence. Encrypted raw frames are not decoded SMP messages.'),
    'link_layer_encryption_or_host_controller_state': (
        (10,65,66,67,68,69,70,71,72,100),
        'Needs independently observed LL encryption state, supported procedure/ACK/receipt, LTK availability '
        'and/or actual controller notification. Current plaintext SMP capture and ESP32 application logs do not establish these.'),
}


def build_inventory():
    contracts = _contract_map()
    blockers = {}
    for group, (numbers, reason) in GROUPS.items():
        for n in numbers:
            if n in blockers:
                raise ValueError('duplicate blocker classification')
            blockers[n] = (group, reason)
    rows = []
    seen = set()
    for path in sorted(RULES.glob('*.json')):
        rule = json.loads(path.read_text(encoding='utf-8'))
        rid = rule['rule_id']
        n = int(rid.rsplit('-',1)[1])
        if n in seen or path.stem != rid:
            raise ValueError('duplicate/mismatched rule identity: '+rid)
        seen.add(n)
        contract = contracts.get(rid)
        if contract is not None:
            if n in blockers or contract_digest(rule) != contract['rule_sha256']:
                raise ValueError('inconsistent contract classification: '+rid)
            kind = contract['kind']
            if kind == 'exchange':
                status = 'scoped_host_exchange_contract'
                note = ('Only a uniquely associated actual serialized Pairing Request and captured complete '
                        'Pairing Response, same link and device correlation; host TX is not proof of air delivery.')
            elif kind == 'post_failure':
                status = 'scoped_positive_terminal_order_contract'
                note = ('Additional opt-in first-active-frame passive window; only a positive, attributable '
                        'same-link continuation with changed SN can be graded. Silence is always inconclusive.')
            else:
                status = 'scoped_host_rx_contract'
                note = ('Existing captured occurrence contract; not proof of full history, independent RF '
                        'direction or hardware coverage.')
            group = None
        else:
            group, note = blockers[n]  # missing assessment is an error
            status = 'excluded_from_current_campaign_evidence_scope'
        rows.append({'rule_id':rid, 'title':rule['title'], 'adapter_status':status,
                     'contract':contract, 'primary_blocker':group,
                     'referenced_facts':_rule_facts(rule), 'evidence_note':note,
                     'hardware_certified':False})
    if seen != set(range(1,103)) or set(blockers) != seen - {int(r.rsplit('-',1)[1]) for r in contracts}:
        raise ValueError('inventory does not cover exactly the fixed rule collection')
    return {'format':2, 'note':'Evidence scope only; no rule approval or hardware certification.', 'rules':rows}


def audit():
    inventory = build_inventory()
    if inventory != json.loads(INVENTORY.read_text(encoding='utf-8')):
        raise ValueError('saved campaign evidence inventory differs from current rules/contracts')
    rows = inventory['rules']
    counts = Counter(r['adapter_status'] for r in rows)
    return {'executable_drafts':len(rows), 'audited_requirements':len(rows),
            'campaign_evidence_contracts':sum(r['contract'] is not None for r in rows),
            'one_sided_state_contracts':counts['scoped_positive_terminal_order_contract'],
            'excluded_from_current_capture_scope':counts['excluded_from_current_campaign_evidence_scope'],
            'evidence_categories':dict(sorted(counts.items())),
            'blockers':dict(sorted(Counter(r['primary_blocker'] for r in rows if r['primary_blocker']).items())),
            'hardware_certified':False, 'human_approved':0}


def main():
    # No automatic rewrite: the checked-in inventory is a frozen audit artifact.
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(json.dumps(audit(), indent=2, sort_keys=True))
    print('GATE: EVIDENCE SCOPE AUDITED / HARDWARE AND HUMAN REVIEW NOT CERTIFIED')


if __name__ == '__main__':
    main()
