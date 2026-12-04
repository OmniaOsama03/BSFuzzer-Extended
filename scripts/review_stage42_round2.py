"""Offline review only. No approval, no hardware verdict, no API calls."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "srcs"))

from Oracle.adapters.semfuzz import normalize_semfuzz_line, TraceError
from Oracle.evaluator import _rule_result
from Oracle.expr import Context
from Oracle.schema import validate_trace
from RuleProposal.clauses import normalize
from RuleProposal.round2 import audit, catalogue, build_rule


def pdf_audit():
    """Check each cited original PDF page, not only the extracted repository text."""
    from RuleProposal.round2 import ROOT
    pages={}; hits=0
    punctuation=str.maketrans({'“':'"','”':'"','‘':"'",'’':"'"})
    for candidate in catalogue():
        ref=candidate['pdf_reference']; path=ref['path']
        if path not in pages:
            pages[path]=subprocess.check_output(['pdftotext',str(ROOT/path),'-'],text=True).split('\f')
        anchor=normalize(candidate['spec']['text'].translate(punctuation))
        text=normalize(pages[path][ref['pdf_page_1_based']-1].translate(punctuation))
        if anchor not in text: raise ValueError('PDF anchor mismatch: '+candidate['requirement_id'])
        hits+=1
    return hits


def historical(path):
    # Positive recorded fields only. No use of expected behaviour, no assertion
    # that historical host RX is independently attributed DUT evidence.
    rules=[build_rule(c) for c in catalogue() if c['requirement_id'] in ('REQ-R1-001','REQ-R1-011','REQ-R1-012','REQ-R1-013','REQ-R1-014')]
    stats={r['rule_id']:Counter() for r in rules}; records=errors=0
    with Path(path).open(encoding='utf-8') as stream:
        for index,line in enumerate(stream,1):
            if not line.strip(): continue
            try: trace=normalize_semfuzz_line(line,str(path),index)
            except TraceError: errors+=1; continue
            if validate_trace(trace): errors+=1; continue
            records+=1
            for rule in rules:
                result=_rule_result(rule,Context(trace))
                stats[rule['rule_id']][result['verdict']]+=1
    return {'scope':'historical observed-field diagnostics only; NOT independent labels or DUT verdicts',
            'records':records,'invalid_records':errors,'rules':{k:dict(v) for k,v in stats.items()}}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--pdf',action='store_true',help='also check original PDF pages (requires pdftotext)')
    ap.add_argument('--historical',type=Path,help='optional saved SemFuzz JSONL for field diagnostics')
    args=ap.parse_args()
    report=audit()
    if args.pdf: report['pdf_anchors_verified']=pdf_audit()
    if args.historical: report['historical_diagnostics']=historical(args.historical)
    print(json.dumps(report,indent=2,sort_keys=True))
    print('GATE: DRAFT INTEGRITY PASS / NO HUMAN APPROVAL OR FINAL CAMPAIGN VERDICT')

if __name__=='__main__': main()
