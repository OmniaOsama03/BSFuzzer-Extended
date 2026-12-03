#!/usr/bin/env python3
"""Explicit offline trace validation; never starts BSFuzzer or connects to BLE hardware.

An input trace subset is saved once and shared by both validators. No model call
is possible unless --mode is llm/both AND --live is present. This is a testing
runner, not a frozen experimental protocol or ground-truth grader.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "srcs"))
from BSFuzz.project_paths import load_project_config  # noqa: E402
from BSFuzz.srcs.Bug_Verification import Validation  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for part in iter(lambda: f.read(1024 * 1024), b""):
            h.update(part)
    return h.hexdigest()


def version_or_none(package):
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def select_lines(path: Path, branch: str, limit: int | None, only_line: int | None):
    records = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or (only_line is not None and only_line != line_no):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in input line {line_no}: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"Input line {line_no} is not a JSON object")
        record_branch = Validation.classify_record(record)
        if branch != "all" and record_branch != branch:
            continue
        records.append((line_no, record, line))
        if limit is not None and len(records) >= limit:
            break
    if not records:
        raise ValueError(f"No {branch} records selected from {path}")
    return records


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("llm", "deterministic", "both", "none"), required=True,
                   help="Which validator runs; 'both' uses identical recorded traces")
    p.add_argument("--input", type=Path, required=True, help="BSFuzzer JSONL trace file")
    p.add_argument("--out-dir", type=Path, help="New directory (must not already exist)")
    p.add_argument("--branch", choices=("field", "state", "all"), default="all",
                   help="Which stored trace types to select; does not change their meaning")
    p.add_argument("--line", type=int, help="One 1-based source file line number")
    p.add_argument("--limit", type=int, help="Max selected records (required for live LLM runs)")
    p.add_argument("--field-rules", type=Path, help="Original BSFuzzer field reference-rule file")
    p.add_argument("--state-rules", type=Path, help="Original BSFuzzer state reference-rule file")
    p.add_argument("--oracle-rules", type=Path, help="Approved deterministic oracle rules directory")
    p.add_argument("--retrieval-k", type=int, help="Original retrieval top-k; set explicitly for live LLM runs")
    p.add_argument("--max-iterations", type=int, help="Agent iteration cap; set explicitly for live LLM runs")
    p.add_argument("--agent-timeout-seconds", type=int, default=90,
                   help="Agent execution-time limit; does not replace process-level timeout")
    p.add_argument("--live", action="store_true", help="Explicitly authorize paid model calls")
    p.add_argument("--allow-unapproved-diagnostic", action="store_true",
                   help="Permit empty/rejected rule sets for development diagnostics only")
    p.add_argument("--dry-run", action="store_true", help="Inspect selection without writing or model calls")
    return p


def check_args(args):
    if not args.input.is_file():
        raise ValueError(f"Input does not exist: {args.input}")
    for field in ("limit", "line", "retrieval_k", "max_iterations", "agent_timeout_seconds"):
        value = getattr(args, field)
        if value is not None and value <= 0:
            raise ValueError(f"--{field.replace('_','-')} must be positive")
    uses_llm = args.mode in ("llm", "both")
    uses_oracle = args.mode in ("deterministic", "both")
    if uses_llm and not args.dry_run:
        if not args.live:
            raise ValueError("LLM validation requires --live (paid requests)")
        if args.limit is None or args.retrieval_k is None or args.max_iterations is None:
            raise ValueError("Live LLM requests require explicit --limit, --retrieval-k, and --max-iterations")
        if not args.field_rules or not args.state_rules:
            raise ValueError("Live LLM requests require --field-rules and --state-rules")
    if uses_oracle and not args.dry_run:
        if not args.oracle_rules or not args.oracle_rules.is_dir():
            raise ValueError("Deterministic validation requires an existing --oracle-rules directory")
    if not args.dry_run and args.out_dir is None:
        raise ValueError("--out-dir is required except in --dry-run")
    if args.out_dir is not None:
        root = ROOT.resolve()
        out = args.out_dir.resolve()
        if out == root or root in out.parents:
            raise ValueError("Output directory must be outside the Git repository to protect raw evidence")
        if not args.dry_run and out.exists():
            raise FileExistsError(f"Output directory exists (refusing to overwrite): {out}")


def run(args, llm_evaluator=None, oracle_main=None):
    check_args(args)
    input_file = args.input.resolve()
    selected = select_lines(input_file, args.branch, args.limit, args.line)
    branches = {branch: sum(Validation.classify_record(r) == branch for _, r, _ in selected)
                for branch in ("field", "state", "unclassified")}
    print(f"Selection: {len(selected)} records from {input_file.name}; branches={branches}")
    print(f"Mode: {args.mode}; live_llm_calls_authorized={bool(args.live and not args.dry_run)}")
    if args.dry_run:
        print("DRY RUN: no files or model calls")
        return None
    strict_rules = not args.allow_unapproved_diagnostic
    if args.mode in ("deterministic", "both") and strict_rules:
        from Oracle.rules import load_rules
        loaded = load_rules(args.oracle_rules)
        if not loaded.admitted or loaded.rejected:
            raise ValueError("Strict rule-set gate failed: empty or rejected rules")
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    # The two validators receive precisely the same subset, with original source line mapping.
    subset = out / "selected_traces.jsonl"
    subset.write_text("\n".join(raw for _, _, raw in selected) + "\n", encoding="utf-8")
    (out / "source_line_map.jsonl").write_text("".join(json.dumps({
        "subset_line": i, "source_line": line_no,
        "test_id": f"{input_file.name}:{line_no}",
    }, sort_keys=True) + "\n" for i, (line_no, _, _) in enumerate(selected, 1)), encoding="utf-8")

    conf = load_project_config("config/semresult_config.json")
    try:
        rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                      text=True, stderr=subprocess.DEVNULL).strip()
        git_dirty = bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"],
                                                 cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip())
    except (OSError, subprocess.CalledProcessError):
        rev, git_dirty = None, None
    manifest = {
        "status": "started", "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": args.mode, "input_file": str(input_file), "input_sha256": sha256(input_file),
        "selected_sha256": sha256(subset), "selected_count": len(selected),
        "branch_selection": args.branch, "original_line": args.line,
        "git_commit": rev, "git_dirty_tracked_files": git_dirty,
        "validation_config_sha256": sha256(ROOT / "config/semresult_config.json"),
        "validator_implementation_sha256": sha256(ROOT / "srcs/Bug_Verification/Validation.py"),
        "hardware_access": "none_offline_validation_only",
        "llm": {"provider": conf["llm"]["field_model_provider"],
                "field_model": conf["llm"]["field_model"],
                "state_model": conf["llm"]["state_model"],
                "base_model": conf["llm"]["base_model"],
                "embedding_model": conf["llm"].get("embedding_model"),
                "temperature": conf["llm"]["temperature"],
                "retrieval_k": args.retrieval_k, "max_iterations": args.max_iterations,
                "agent_timeout_seconds": args.agent_timeout_seconds},
        "reference_files": {}, "dependency_versions": {
            pkg: version_or_none(pkg) for pkg in
            ("langchain-classic", "langchain-openai", "langchain-community", "faiss-cpu")},
        "strict_oracle_rule_gate": strict_rules if args.mode in ("deterministic", "both") else None,
        "independent_ground_truth": "not_provided",
        "fairness_of_validator_evidence": "not_established; audit before accuracy evaluation",
        "methodological_status": "development_smoke_test_not_final_evaluation",
    }
    for label, path in (("field_rules",args.field_rules), ("state_rules",args.state_rules)):
        if path is not None:
            manifest["reference_files"][label] = {"path":str(path.resolve()),
               "sha256":sha256(path) if path.is_file() else None}
    if args.oracle_rules is not None:
        rule_files = sorted(args.oracle_rules.glob("*.json"))
        manifest["reference_files"]["oracle_rules"] = {
            "directory": str(args.oracle_rules.resolve()),
            "files_sha256": {p.name: sha256(p) for p in rule_files},
        }
    if args.mode in ("llm", "both"):
        manifest["reference_files"]["faiss_indexes"] = {
            name: {
                "directory": path,
                "files_sha256": {
                    filename: sha256(Path(path)/filename) if (Path(path)/filename).is_file() else None
                    for filename in ("index.faiss", "index.pkl")
                },
            } for name, path in (
                ("smp", conf["faiss_index_path"]["smp_faiss_index_path"]),
                ("l2cap", conf["faiss_index_path"]["l2cap_faiss_index_path"]),
                ("att", conf["faiss_index_path"]["att_faiss_index_path"]),
                ("ll", conf["faiss_index_path"]["ll_faiss_index_path"]),
            )
        }
    metadata = out / "validation_manifest.json"
    metadata.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    try:
        if args.mode in ("deterministic", "both"):
            if oracle_main is None:
                from Oracle.cli import main as oracle_main
            oracle_args = ["--rules", str(args.oracle_rules), "--semfuzz", str(subset),
                               "--evidence-type", "recorded", "--out", str(out / "oracle_verdicts.jsonl")]
            if strict_rules:
                oracle_args.append("--require-approved-rules")
            ret = oracle_main(oracle_args)
            if ret not in (None, 0):
                raise RuntimeError(f"Oracle CLI exited with code {ret}")
        if args.mode in ("llm", "both"):
            if llm_evaluator is None:
                llm_evaluator = Validation.evaluate_one
            cache = {}
            with (out / "llm_verdicts.jsonl").open("w", encoding="utf-8") as f:
                for original_line_no, record, _ in selected:
                    try:
                        result = llm_evaluator(record, original_line_no,
                             field_rules=str(args.field_rules), state_rules=str(args.state_rules),
                             k_value=args.retrieval_k, max_iterations=args.max_iterations,
                             max_execution_time=args.agent_timeout_seconds, agent_cache=cache,
                             source_id=input_file.name)
                    except Exception as exc:
                        # A per-record failure is recorded once and never retries the same index.
                        result = {"test_id":f"{input_file.name}:{original_line_no}",
                                  "branch":Validation.classify_record(record),
                                  "status":"error", "error":f"{type(exc).__name__}: {exc}",
                                  "verdict":None}
                    f.write(json.dumps(result, sort_keys=True, default=str) + "\n")
                    f.flush()
        manifest["status"] = "completed"
    except KeyboardInterrupt:
        manifest["status"] = "interrupted"
        manifest["execution_error"] = "KeyboardInterrupt"
        raise
    except Exception as exc:
        manifest["status"] = "failed"
        manifest["execution_error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        manifest["finished_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        metadata.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Records saved in: {out}")
    print("No accuracy or Bluetooth-compliance claims are made by this smoke test.")
    return out


def main(argv=None):
    try:
        return 0 if run(parser().parse_args(argv)) is not False else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"VALIDATION ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
