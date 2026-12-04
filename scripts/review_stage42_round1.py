"""Read-only Round 1 catalogue audit. Does not generate or approve any rules."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'srcs'))
from RuleProposal.round1 import verify_catalogue


def main():
    try:
        report = verify_catalogue()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('STOP: Round 1 audit failed:', exc)
        return 2
    print(json.dumps(report, indent=2))
    print('GATE: ROUND 1 SOURCE AND DRAFT INTEGRITY PASS / NO APPROVAL OR FINAL VERDICT')
    return 0


if __name__ == '__main__':
    sys.exit(main())
