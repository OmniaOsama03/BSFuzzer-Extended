"""Offline draft integrity audit; does not approve rules or start experiments."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'srcs'))
from RuleProposal.round3 import audit


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pdf',action='store_true',help='recheck original PDF pages with pdftotext')
    args=parser.parse_args()
    try:
        print(json.dumps(audit(pdf=args.pdf),indent=2,sort_keys=True))
        print('GATE: DRAFT INTEGRITY PASS / NO APPROVAL OR HARDWARE CERTIFICATION')
    except (OSError,ValueError,KeyError) as exc:
        print('STOP: '+str(exc),file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
