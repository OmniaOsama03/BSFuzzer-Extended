"""Offline Stage 4.1 evidence projection. Does not run BLE, LLMs, or rules."""
import argparse
import json
from pathlib import Path
import sys

from srcs.Oracle.adapters.campaign import read_campaign


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--run-dir", type=Path)
    source.add_argument("--latest", action="store_true", help="latest saved integrated campaign with summary")
    parser.add_argument("--out", type=Path, help="new JSON evidence report; never overwrite existing file")
    args = parser.parse_args(argv)
    try:
        folder = args.run_dir
        if args.latest:
            candidates = sorted(p for p in (Path.home()/"bsfuzzer_verification").glob("stage338b_fuzz_loop_*")
                                if (p/"summary.json").is_file() and (p/"manifest_snapshot.json").is_file())
            if not candidates:
                raise ValueError("no completed saved integrated campaign found")
            folder = candidates[-1]
        report = read_campaign(folder)
        if args.out:
            # Exclusive creation prevents clobbering logs or existing reports.
            with args.out.expanduser().open("x", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
        print("CAMPAIGN_DIR=" + str(folder.expanduser().resolve()))
        print(json.dumps({k: v for k, v in report.items() if k != "cases"}, indent=2, sort_keys=True))
        print("GATE: CAMPAIGN EVIDENCE CONSISTENT / DEVELOPMENT ONLY / NO BLE OR SPEC VERDICT")
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print("STOP: campaign evidence review failed: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
