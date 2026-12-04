"""Run scoped campaign evidence diagnostics or approved-rule validation offline."""
import argparse
import json
from pathlib import Path
import sys

from srcs.Oracle.adapters.campaign_validation import validate_campaign


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--run-dir', type=Path)
    source.add_argument('--latest', action='store_true')
    parser.add_argument('--rules', type=Path, required=True)
    parser.add_argument('--draft-diagnostics', action='store_true', help='explicitly diagnostic, never final verdicts')
    parser.add_argument('--reviewed', action='store_true', help='use Stage 4.6 corrected rule contracts')
    parser.add_argument('--timeline', action='store_true', help='enable additional Stage 4.7 host/dongle timeline contracts; requires --reviewed')
    parser.add_argument('--out', type=Path, help='exclusive new JSON report (never overwrite)')
    args = parser.parse_args(argv)
    try:
        folder = args.run_dir
        if args.latest:
            choices = sorted(p for p in (Path.home() / 'bsfuzzer_verification').glob('stage338b_fuzz_loop_*')
                             if (p / 'summary.json').is_file() and (p / 'manifest_snapshot.json').is_file())
            if not choices:
                raise ValueError('no saved completed campaign')
            folder = choices[-1]
        report = validate_campaign(folder, args.rules, diagnostic=args.draft_diagnostics, reviewed=args.reviewed, timeline=args.timeline)
        if args.out:
            with args.out.expanduser().open('x', encoding='utf-8') as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write('\n')
        print('CAMPAIGN_DIR=' + str(folder.expanduser().resolve()))
        print(json.dumps({k: v for k, v in report.items() if k != 'cases'}, indent=2, sort_keys=True))
        print('GATE: SCOPED OBSERVATIONS ONLY / FULL EXPERIMENT NOT CERTIFIED')
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('STOP: campaign validation: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
