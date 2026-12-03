#!/usr/bin/env python3
"""Stage 3.3.11 immutable inventory and explicit original-state exclusions.

Read-only: does not authorize, remap, splice, reorder, shorten, or send state
sequences. Report all 350 with exact source indices and refusal reasons. The
607 candidate total is static eligibility, NOT 607 executed tests and NOT 350
authenticated-state test cases. Refuse metadata drift before writing results.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from scripts.stage339_experiment_planner import planned_catalog
from scripts import plan_stage33_mutations as planner
from srcs.Test_Seq_Generation.xml_metadata_selection import select_xml_metadata


def report_scope(plan_dir, *, expected_candidates=None):
    plan_dir=Path(plan_dir).expanduser().resolve()
    plan=json.loads((plan_dir/'summary.json').read_text())
    if plan.get('kind')!='stage33_1_read_only_planning_not_execution':
        raise ValueError('Unexpected mutation-plan format')
    selected=select_xml_metadata(str(planner.resolve_config_path(
        json.loads(planner.CONFIG.read_text())['semfuzz']['xml_file_path'],
        json.loads(planner.CONFIG.read_text())['llm']['model_provider'])))
    xml=Path(plan['xml_path_used']).resolve()
    expected_sha=plan['input_sha256'].get(str(xml),plan['input_sha256'].get(str(xml.relative_to(ROOT)) if ROOT in xml.parents else ''))
    if expected_sha is None or not xml.is_file() or planner.digest(xml)!=expected_sha:
        raise ValueError('Planning XML missing/modified; do not silently replace metadata')
    if selected.sha256!=expected_sha:
        raise ValueError('Currently selected XML BYTES differ from reviewed planning XML; export exact BSFUZZ_XML_PATH + SHA256')
    inv, fields, states, eligible_fields, early_states=planned_catalog(plan_dir)
    if inv['xml']['sha256']!=expected_sha:
        raise ValueError('Eligibility audit used different XML metadata')
    count=len(eligible_fields)+len(early_states)
    if expected_candidates is not None and count!=expected_candidates:
        raise ValueError(f'Expected {expected_candidates} candidates but found {count}; STOP, do not force totals')
    state_reasons=Counter()
    rows=[]
    for entry in states:
        eligible=entry['fresh_link_eligible']
        reason=(None if eligible else entry['original_block_reason'])
        if not eligible and not reason:raise ValueError('Blocked sequence without explicit refusal reason')
        if entry['authenticated_replay_authorized'] is not False or not entry['original_seed_preserved']:
            raise ValueError('Authenticated replay or source transformation unexpectedly authorized')
        state_reasons['fresh_link_only' if eligible else reason]+=1
        rows.append({'state_seed_index_1_based':entry['state_seed_index_1_based'],
                     'original_seed_preserved':True,
                     'status':('FRESH_LINK_STATIC_ELIGIBLE_NOT_AUTHENTICATED' if eligible else 'BLOCKED_NO_AUTHENTICATED_REPLAY'),
                     'blocked_reason':reason,
                     'candidate_checkpoint_not_authorization':entry['checkpoint_candidate']})
    if len(rows)!=350 or len(eligible_fields)+len([f for f in fields if f['readiness']!='READY_STATIC'])!=4149:
        raise ValueError('Mutation inventory count mismatch')
    return ({'kind':'stage3311_readonly_original_state_scope_audit',
             'reference_plan_sha256':planner.digest(plan_dir/'summary.json'),
             'planning_xml_path':str(xml),'selected_xml_path':str(Path(selected.path).resolve()),
             'xml_paths_differ_but_bytes_match':Path(selected.path).resolve()!=xml,
             'xml_sha256':expected_sha,
             'original_field_occurrences':len(fields),
             'field_statically_eligible':len(eligible_fields),
             'field_excluded_with_reason':len(fields)-len(eligible_fields),
             'original_state_sequences':len(rows),
             'state_fresh_link_only_eligible':len(early_states),
             'state_blocked_from_authenticated_replay':len(rows)-len(early_states),
             'state_disposition_counts':dict(sorted(state_reasons.items())),
             'authenticated_state_sequences_approved':0,
             'statically_eligible_candidates_not_executed':count,
             'original_state_values_modified':False,
             'phase3_irk_in_canonical_candidate_count':False,
             'all_supported_candidates_actually_executed':False,
             'final_equal_budget_comparison_complete':False,
             'no_spec_or_RF_verdict':True,
             'interpretation':'Static eligible and fresh-link seeds only; authenticated-state replay remains blocked.'},rows)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan-dir',required=True,type=Path)
    p.add_argument('--out-dir',required=True,type=Path)
    p.add_argument('--expect-candidates',type=int)
    a=p.parse_args(argv)
    try:
        out=a.out_dir.expanduser().resolve()
        if out==ROOT or ROOT in out.parents or out.exists():
            raise ValueError('Output must be NEW, outside the repository')
        summary,rows=report_scope(a.plan_dir,expected_candidates=a.expect_candidates)
        os.umask(0o077)
        out.mkdir(parents=True,mode=0o700)
        (out/'scope_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
        with (out/'state_disposition.jsonl').open('w') as fh:
            for row in rows:fh.write(json.dumps(row,sort_keys=True)+'\n')
        print('STAGE 3.3.11 ORIGINAL STATE SCOPE REVIEW (NO BLE)')
        print(json.dumps(summary,indent=2))
        print('SCOPE_DIR='+str(out))
        print('NO state replay authorization, packet changes, or omitted source indices')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print('GATE: STOP / SCOPE AUDIT: '+str(exc),file=sys.stderr)
        return 2

if __name__=='__main__':sys.exit(main())
