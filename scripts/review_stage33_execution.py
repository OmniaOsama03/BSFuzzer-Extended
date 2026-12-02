#!/usr/bin/env python3
"""Stage 3.3.2 — verify Stage 3.3.1 evidence and export an execution *design*.

NO BLE, radio, mutation, crypto, LLM, verdict, or coverage computation.
NO test case is authorized to execute by this script. The emitted design is a
reviewable contract, NOT a scheduler. Its policies are visible and fail-closed.

  python scripts/review_stage33_execution.py --plan-dir /path/to/plan --verify
  python scripts/review_stage33_execution.py --plan-dir /path/to/plan \\
       --write-out ~/bsfuzzer_verification/stage33_reviews/review_01
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

# Same-directory import of the existing Stage 3.3.1 read-only planner.
import plan_stage33_mutations as planner

ROOT = Path(__file__).resolve().parents[1]

# These are PROPOSED, EXPLICITLY UNAPPROVED semantics, not active software paths.
# Changes require review and a separate implementation commit.
POLICY = {
    "scope": "stage33_2_design_review_only_not_mutation_execution",
    "approval": "NOT_APPROVED_FOR_EXECUTION",
    "baseline": "Do not alter Just Works, original LLM/oracle, original seed values, or evaluation budgets.",
    "mutation": {
        "preserve_original_value": True,
        "no_truncation_or_replacement": True,
        "no_silent_repair_of_packet_or_authentication_values": True,
        "no_implicit_xml_width_fallback": True,
        "requested_value_and_transmitted_bytes_must_be_recorded_separately": True,
        "no_claim_of_air_delivery_from_driver_send": True,
    },
    "prerequisites": {
        "source": "Stage 3.2 verified Passkey reference path and strict receive helper",
        "rule": "Only exact unmutated chronological prefix; abort injection if any prerequisite is missing or uncertain.",
        "unmutated_stage32_reference_must_remain_a_separate_regression": True,
        "encrypted_stage_replay": "UNIMPLEMENTED — no executable Phase 3 or LL mutation scheduling",
    },
    "cryptography": {
        "rule": "No automatic alteration of mutation or recalculation of dependent f4/f5/f6 values to force completion.",
        "after_mutation": "STOP until a separately reviewed, target-specific continuation policy exists",
        "transmission_on_encrypted_link": "Requires separate design for one correct normal LL encryption/MIC layer; no raw ciphertext mutation implied.",
        "mismatched_internal_vs_transmitted_pairing_request": "BLOCK_CONTINUATION, record the mismatch; do not relabel implementation desync as a DUT defect.",
        "unknown_or_inconsistent_state": "ABORT and preserve evidence; never guess or restart invisibly.",
    },
    "observations": {
        "execution_axis": ["not_attempted", "preflight_blocked", "prerequisite_failed", "send_attempted", "send_exception", "interrupted"],
        "peer_axis": ["not_observed", "peer_response", "peer_pairing_failed", "peer_disconnect", "timeout", "undecodable_or_unknown"],
        "validation_axis": ["not_evaluated", "compliant", "noncompliant", "inconclusive"],
        "fault_axis": ["not_assessed", "candidate_only", "independently_confirmed", "not_confirmed"],
        "separate_axes_required": True,
        "explicit_rule_and_independent_evidence_required_for_noncompliance": True,
        "timeout_or_peer_rejection_is_not_automatically_a_vulnerability": True,
    },
    "coverage": {
        "metric_status": "NOT_DEFINED_OR_COMPUTED_HERE",
        "rule": "Review and freeze the reference state/transition graph and denominator before experiments.",
        "confirm_round_number_is_a_parameter_not_an_automatic_new_state": True,
        "packet_sent_is_not_proof_of_state_transition": True,
        "just_works_comparability_review_required": True,
    },
    "excluded_from_stage33_2_execution": [
        "All field mutations: this is a nonexecuting design stage",
        "All 350 state sequences: no semantic injection-point mapping has been approved",
        "Phase 3 SMP packet categories: inventory only",
        "Link Layer mutations: inventory only",
        "Persistent bond reuse: not supported by reference pairing runner",
    ],
    "future_implementation_decisions_requiring_review": [
        "Target packet/field scope and unsupported-case accounting",
        "Mapping of state-sequence seeds to deliberate noncanonical injection positions",
        "Exact target-specific continuation, timeout, and peer-response policy",
        "Treatment of mutation-dependent cryptographic state and on-wire encoding",
        "Which encrypted-phase / Phase 3 targets are in scope",
        "Frozen coverage graph and comparison methodology",
    ],
}


def _load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'))


def _load_jsonl(path: Path):
    with path.open('r', encoding='utf-8') as stream:
        return [json.loads(line) for line in stream if line.strip()]


def _input_path(label: str, *, explicit_xml: str) -> Path:
    candidate = Path(label)
    if candidate.is_absolute():
        expected = Path(explicit_xml).resolve()
        if candidate.resolve() != expected:
            raise ValueError('Unrecognized external absolute input: ' + label)
        return expected
    resolved = (ROOT / candidate).resolve()
    if resolved != ROOT and ROOT not in resolved.parents:
        raise ValueError('Plan references an input outside checkout: ' + label)
    return resolved


def inspect(plan_dir: Path) -> dict:
    """Verify complete frozen planner report against its hashed, current inputs.

    Checks full contents, ordering and original seed values, not just counts.
    Any modified report or source requires a fresh 3.3.1 plan, not an override.
    """
    plan_dir = Path(plan_dir).expanduser().resolve()
    summary = _load_json(plan_dir / 'summary.json')
    if summary.get('schema_version') != 1 or summary.get('kind') != 'stage33_1_read_only_planning_not_execution':
        raise ValueError('Not an understood Stage 3.3.1 read-only report')
    hashes = summary.get('input_sha256')
    if not isinstance(hashes, dict) or len(hashes) < 8:
        raise ValueError('Missing or incomplete planner input hashes')
    for label, expected in hashes.items():
        path = _input_path(label, explicit_xml=summary['xml_path_used'])
        if not path.is_file() or planner.digest(path) != expected:
            raise ValueError('Planner input changed; regenerate Stage 3.3.1 report: ' + label)

    cfg = _load_json(planner.CONFIG)
    provider = cfg['llm']['model_provider']
    seed_path = planner.resolve_config_path(cfg['semfuzz']['field_seed_file_path'], provider)
    state_path = planner.resolve_config_path(cfg['semfuzz']['state_seed_file_path'], provider)
    for path in (planner.CONFIG, planner.FUZZER, planner.FULL_PAIRING,
                 planner.PREFIX, planner.DEVICE, seed_path, state_path,
                 Path(summary['xml_path_used'])):
        key = str(path.relative_to(ROOT)) if ROOT in path.parents else str(path)
        if hashes.get(key) != planner.digest(path):
            raise ValueError('Planning report omitted or mismatched a required input: ' + key)

    canonical = planner.canonical_from_source(planner.FUZZER.read_text(encoding='utf-8'))
    reference = planner.reference_prefix_from_source(planner.FULL_PAIRING.read_text(encoding='utf-8'))
    if canonical[:len(reference)] != reference or canonical != summary.get('canonical_tokens'):
        raise ValueError('Mismatch in exact canonical/reference pairing path')
    fields = _load_json(seed_path)
    states = _load_json(state_path)
    expected_field, expected_state, expected_unused = planner.make_plan(
        fields, states, canonical, planner.xml_metadata(Path(summary['xml_path_used'])))
    actual_field = _load_jsonl(plan_dir / 'field_positions.jsonl')
    actual_state = _load_jsonl(plan_dir / 'state_inventory.jsonl')
    if actual_field != expected_field:
        raise ValueError('Field planner report differs from original mutation values or positions')
    if actual_state != expected_state:
        raise ValueError('State planner report differs from original sequences')
    if summary.get('unscheduled_packet_inventory') != expected_unused:
        raise ValueError('Unscheduled packet inventory does not match current seeds')
    if summary.get('field_occurrences') != len(actual_field) or summary.get('state_seed_sequences') != len(actual_state):
        raise ValueError('Planner summary counts disagree with rows')
    if any(row.get('execution_authorized') is not False for row in actual_field + actual_state):
        raise ValueError('Planner claims to authorize execution; refusing')
    return {'plan_dir': plan_dir, 'summary': summary,
            'field_rows': actual_field, 'state_rows': actual_state,
            'unused': expected_unused}


def build_review(evidence: dict) -> tuple[dict, list[dict]]:
    rows = evidence['field_rows']
    prechecks = Counter(row['xml_precheck'] for row in rows)
    review_rows = []
    for row in rows:
        # No automatic approval, including for rows with valid XML metadata.
        review_rows.append({
            'candidate_index_in_current_field_loop': row['candidate_index_in_current_field_loop'],
            'selected_packet_key': row['selected_packet_key'],
            'seed_index_1_based': row['seed_index_1_based'],
            'round_1_based': row['round_1_based'],
            'phase': row['phase'],
            'step_index_0_based': row['step_index_0_based'],
            'xml_precheck': row['xml_precheck'],
            'xml_metadata_readiness': ('static_check_passed' if row['xml_precheck'] == 'xml_precheck_ok'
                                       else 'static_check_blocked'),
            'execution_authorized': False,
            'transmission': 'not_attempted',
            'peer_observation': 'not_observed',
            'spec_validation': 'not_evaluated',
            'fault_classification': 'not_assessed',
            'continuation': 'not_specified_do_not_execute',
        })
    result = {
        'schema_version': 1,
        'kind': 'stage33_2_verified_nonexecuting_execution_contract',
        'generated_utc': datetime.now(timezone.utc).isoformat(),
        'source_planning_report': str(evidence['plan_dir']),
        'planning_inputs_sha256': evidence['summary']['input_sha256'],
        'selected_xml_path': evidence['summary']['xml_path_used'],
        'selected_xml_source': evidence['summary']['xml_selection'],
        'field_occurrences_reviewed': len(rows),
        'state_sequences_pending_manual_mapping': len(evidence['state_rows']),
        'unscheduled_packet_types': len(evidence['unused']),
        'xml_prechecks': dict(sorted(prechecks.items())),
        'execution_approved_count': 0,
        'policy_proposal': POLICY,
        'not_proven': [
            'Correct packet construction or on-air delivery for any mutation',
            'Hardware state-reachability of any planned injection point',
            'Any Bluetooth specification violation or vulnerability',
            'Runtime acceptance of the XML static prechecks',
            'State or transition coverage for either pairing configuration',
        ],
    }
    return result, review_rows


def write_review(out: Path, data: dict, rows: list[dict]):
    out = Path(out).expanduser().resolve()
    if out == ROOT or ROOT in out.parents:
        raise ValueError('Output must remain outside the source repository')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chmod(out, 0o700)
    path = out / 'execution_contract.json'
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    os.chmod(path, 0o600)
    path = out / 'candidate_review.jsonl'
    with path.open('w', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True) + '\n')
    os.chmod(path, 0o600)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan-dir', type=Path, required=True,
                        help='Existing Stage 3.3.1 planner directory (explicit; no latest-run guessing)')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--verify', action='store_true', help='Verify plan and report summary; create no files')
    mode.add_argument('--write-out', type=Path, help='Explicit new report directory, outside repository')
    parser.add_argument('--candidate-index', type=int,
                        help='Optional one-based index to print; never authorize it')
    args = parser.parse_args(argv)
    evidence = inspect(args.plan_dir)
    data, rows = build_review(evidence)
    print('STAGE 3.3.2 VERIFIED EXECUTION DESIGN — NO BLE / NO MUTATIONS')
    print('Field occurrences checked:', len(rows))
    print('XML prechecks:', data['xml_prechecks'])
    print('State sequences pending manual mapping:', data['state_sequences_pending_manual_mapping'])
    print('Execution approved:', 0)
    if args.candidate_index is not None:
        if not 1 <= args.candidate_index <= len(rows):
            parser.error('Candidate index outside report')
        print('Candidate (NOT AUTHORIZED):', json.dumps(rows[args.candidate_index - 1], indent=2))
    if args.write_out:
        print('Review directory:', write_review(args.write_out, data, rows))
    else:
        print('Verified only; no report written.')
    print('No mutation packet generated or transmitted. No pairing, oracle, coverage, or source file modified.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
