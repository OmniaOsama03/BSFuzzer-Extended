#!/usr/bin/env python3
"""Read-only audit of BSFuzzer's PRE-EXISTING field-mutation seed file.

This does not generate seeds, run BSFuzzer, contact an LLM, open the BLE dongle,
filter mutations, or edit any project input. It mirrors the currently active
field-mutation selection loop in srcs/Test_Seq_Generation/SemFuzz.py and reports
static metadata/Scapy checks. Passing is not a guarantee of OTA execution.
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CFG = ROOT / "config" / "semfuzz_config.json"
DEFAULT_XML = ROOT / "data" / "sem_seed" / "merged.xml"
FUZZ_SOURCE = ROOT / "srcs" / "Test_Seq_Generation" / "SemFuzz.py"
DEVICE_CFG = ROOT / "srcs" / "Config_File" / "Esp32" / "config.py"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def expand_path(path: str, provider: str, root: Path = ROOT) -> Path:
    return Path(path.replace("${PROJECT_ROOT}", str(root)).replace("${model_provider}", provider)).expanduser().resolve()


def _constant_list_expression(node: ast.AST):
    """Statically extract existing base paths WITHOUT importing BLE / opening radio."""
    if isinstance(node, ast.List):
        return [ast.literal_eval(n) for n in node.elts]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _constant_list_expression(node.left) + _constant_list_expression(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left = _constant_list_expression(node.left)
        times = ast.literal_eval(node.right)
        if not isinstance(times, int) or not 0 <= times <= 1000:
            raise ValueError("Unexpected repetition count in base pairing path")
        return left * times
    raise ValueError(f"Unsupported pairing path AST: {type(node).__name__}")


def pairing_paths_from_source(source: str) -> dict[str, list[str]]:
    tree = ast.parse(source)
    found = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                if target.attr in ("base_sc", "base_sc_passkey", "base_legency"):
                    found[target.attr] = _constant_list_expression(node.value)
    names = {"sc": "base_sc", "sc_passkey": "base_sc_passkey", "legency": "base_legency"}
    missing = [val for val in names.values() if val not in found]
    if missing:
        raise ValueError(f"Cannot audit pairing path(s) {missing}; inspect SemFuzz.py")
    return {key: found[val] for key, val in names.items()}


def xml_field_map(xml_path: Path) -> dict[str, dict[str, str | None]]:
    """Match PacketDescriptionGenerator.get_field_bit_length's first-match behavior."""
    root = ET.parse(xml_path).getroot()
    found = {}
    for packet in root.findall(".//packet"):
        name = packet.get("name")
        if not name:
            continue
        fields = found.setdefault(name, {})
        for field in packet.findall(".//field"):
            field_name = field.get("name")
            if field_name and field_name not in fields:
                node = field.find("field_bit_length")
                fields[field_name] = node.text.strip() if node is not None and node.text else None
    return found


def check_xml(layer: str, field: str, value: str, xml_fields: dict) -> tuple[str, int | None]:
    if layer not in xml_fields:
        return "xml_packet_missing", None
    if field not in xml_fields[layer]:
        return "xml_field_missing", None
    raw_width = xml_fields[layer][field]
    try:
        bits = int(raw_width)
        if bits <= 0 or bits > 65536:
            raise ValueError("unsupported bit length")
    except (ValueError, TypeError):
        return "xml_invalid_bit_length", None
    try:
        decoded = bytes.fromhex(value)
        # bytes.fromhex accepts space; preserve what current code accepts.
    except (ValueError, TypeError):
        return "value_invalid_hex", bits
    if int.from_bytes(decoded, byteorder="big") > (1 << bits) - 1:
        return "value_exceeds_xml_width", bits
    return "xml_precheck_ok", bits


def scapy_field_map(root: Path) -> tuple[dict[str, set[str]] | None, str | None]:
    """Import only Scapy definitions (never Bluetooth_SUL or the radio driver)."""
    sys.path.insert(0, str(root / "libs"))
    try:
        from scapy.layers import bluetooth, bluetooth4LE
        out = {}
        for mod in (bluetooth, bluetooth4LE):
            for name, obj in vars(mod).items():
                # Exclude imported modules/non-classes. Avoid instantiation.
                if isinstance(obj, type) and hasattr(obj, "fields_desc"):
                    try:
                        fields = {field.name for field in obj.fields_desc}
                    except Exception:
                        continue
                    out.setdefault(name, fields)
        return out, None
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def get_block_entries(device_config_source: str) -> list[tuple[str, str, str]]:
    """Extract the literal block_packet from config.py; never import config module."""
    tree = ast.parse(device_config_source)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "fuzz" for t in node.targets):
            if isinstance(node.value, ast.Dict):
                for key, val in zip(node.value.keys, node.value.values):
                    if isinstance(key, ast.Constant) and key.value == "block_packet":
                        try:
                            entries = ast.literal_eval(val)
                            return [(d["packet_name"], d["packet_layer"], d["field_name"]) for d in entries]
                        except (ValueError, TypeError, KeyError) as e:
                            raise ValueError("Unable to audit current block_packet configuration") from e
    raise ValueError("Unable to locate fuzz.block_packet in config.py")


def audit_candidates(data: dict, base_path: list[str], xml_fields: dict, *,
                     resume_from: int = 0, blocked: set[tuple[str, str, str]] | None = None,
                     scapy_fields: dict[str, set[str]] | None = None) -> list[dict]:
    """Enumerate ONLY the candidates the ACTIVE `fuzz()` field loop considers.

    `candidate_index` mirrors the `j` counter in SemFuzz.fuzz(), starting at 1;
    repeated stages in a Passkey base path produce distinct candidate instances.
    """
    blocked = blocked or set()
    rows = []
    j = 0
    for reversed_step, original_packet in enumerate(reversed(base_path)):
        if "ll_" in original_packet:  # exact condition used in the fuzzer
            continue
        packet = original_packet.replace("smp_", "")
        if packet not in data:
            continue
        end = len(base_path) - reversed_step - 1
        for seed_pos, entry in enumerate(data[packet], 1):
            j += 1
            row = {
                "candidate_index": j,
                "pairing_step": end,
                "packet": packet,
                "seed_position_in_packet": seed_pos,
                "seed": entry,
                "seed_packet_label_matches_selected_key": None,
                "xml_check": None,
                "xml_bit_length": None,
                "scapy_check": "not_checked" if scapy_fields is None else None,
                "precheck_outcome": None,
                "expected_current_code_exception": False,
            }
            if not isinstance(entry, list) or len(entry) != 4 or not all(isinstance(v, str) for v in entry):
                row["precheck_outcome"] = "malformed_seed"
                row["expected_current_code_exception"] = j >= resume_from
            else:
                _pkt, layer, field, value = entry
                row["seed_packet_label_matches_selected_key"] = (_pkt == packet)
                # Original fuzz() does not check this label; preserve it as an audit finding only.
                xml_status, bits = check_xml(layer, field, value, xml_fields)
                row["xml_check"], row["xml_bit_length"] = xml_status, bits
                if scapy_fields is not None:
                    if layer not in scapy_fields:
                        row["scapy_check"] = "scapy_layer_missing"
                    elif field not in scapy_fields[layer]:
                        row["scapy_check"] = "scapy_field_missing"
                    else:
                        row["scapy_check"] = "scapy_field_found"
                if j < resume_from:
                    row["precheck_outcome"] = "before_resume_point"
                elif (packet, layer, field) in blocked:
                    row["precheck_outcome"] = "blocked_by_config"
                elif xml_status == "xml_precheck_ok":
                    row["precheck_outcome"] = "reaches_packet_construction"
                    row["expected_current_code_exception"] = row["scapy_check"] in ("scapy_layer_missing", "scapy_field_missing")
                elif xml_status == "value_exceeds_xml_width":
                    row["precheck_outcome"] = "skipped_by_original_width_check"
                else:
                    row["precheck_outcome"] = "likely_unhandled_metadata_error"
                    row["expected_current_code_exception"] = True
            rows.append(row)
    return rows


def summarize(rows: list[dict]) -> dict:
    return {
        "active_candidates": len(rows),
        "xml_checks": dict(sorted(Counter(r["xml_check"] for r in rows).items(), key=lambda x: str(x[0]))),
        "scapy_checks": dict(sorted(Counter(r["scapy_check"] for r in rows).items(), key=lambda x: str(x[0]))),
        "precheck_outcomes": dict(sorted(Counter(r["precheck_outcome"] for r in rows).items(), key=lambda x: str(x[0]))),
        "candidates_with_known_preconstruction_issue": sum(bool(r["expected_current_code_exception"]) for r in rows),
        "by_packet": dict(sorted(Counter(r["packet"] for r in rows).items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pairing", choices=("sc", "sc_passkey", "legency"), default="sc", help="Pairing base path; default sc (previous Just Works smoke test).")
    parser.add_argument("--resume-from", type=int, default=0, help="Fuzz_Session.resume_from for precheck comparison; default 0 audits beginning.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CFG, help="Fuzzer config JSON; default config/semfuzz_config.json")
    parser.add_argument("--seeds", type=Path, help="Override pre-generated seed JSON path (audit-only; never changes fuzzer config).")
    parser.add_argument("--xml", type=Path, help="Override XML metadata file (audit-only).")
    parser.add_argument("--no-scapy", action="store_true", help="Skip optional Scapy field existence checks.")
    parser.add_argument("--out", type=Path, help="Output directory; defaults outside repository in ~/bsfuzzer_verification/mutation_audits")
    args = parser.parse_args(argv)
    if args.resume_from < 0:
        parser.error("--resume-from must be >= 0")
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    provider = cfg["llm"]["model_provider"]
    seeds = (args.seeds or expand_path(cfg["semfuzz"]["field_seed_file_path"], provider)).resolve()
    xml = (args.xml or expand_path(cfg["semfuzz"]["xml_file_path"], provider)).resolve()
    data = json.loads(seeds.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not all(isinstance(v, list) for v in data.values()):
        raise ValueError("Expected seed dataset mapping packet name -> list of mutations")
    base_paths = pairing_paths_from_source(FUZZ_SOURCE.read_text(encoding="utf-8"))
    xml_fields = xml_field_map(xml)
    blocked = set(get_block_entries(DEVICE_CFG.read_text(encoding="utf-8")))
    scapy_fields, scapy_error = (None, "skipped by --no-scapy") if args.no_scapy else scapy_field_map(ROOT)
    rows = audit_candidates(data, base_paths[args.pairing], xml_fields,
                            resume_from=args.resume_from, blocked=blocked, scapy_fields=scapy_fields)
    now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out = (args.out or Path.home() / "bsfuzzer_verification" / "mutation_audits" / f"audit_{now}_{args.pairing}").resolve()
    out.mkdir(parents=True, exist_ok=False)
    summary = {
        "audit_type": "read_only_static_mutation_metadata_audit",
        "created_at_utc": now,
        "pairing": args.pairing,
        "resume_from": args.resume_from,
        "seed_source": str(seeds),
        "seed_sha256": sha256_file(seeds),
        "fuzzer_config_source": str(args.config.resolve()),
        "fuzzer_config_sha256": sha256_file(args.config.resolve()),
        "xml_source": str(xml),
        "xml_sha256": sha256_file(xml),
        "fuzzer_source_sha256": sha256_file(FUZZ_SOURCE),
        "device_config_sha256": sha256_file(DEVICE_CFG),
        "provider_label_in_fuzzer_config": provider,
        "all_seed_entries_in_file": sum(len(entries) for entries in data.values()),
        "all_packet_categories_in_seed_file": len(data),
        "scapy_audit_error": scapy_error,
        "notes": [
            "Candidate index is 1-based, matching the current Fuzz_Session.fuzz j counter; it is NOT the number of transmitted packets.",
            "Only the currently active field-mutation loop is audited. Commented-out mutation loops and state mutations are excluded.",
            "A seed may be listed once for each repetition of a packet in the pairing path (notably Passkey Entry).",
            "This audit checks static metadata and class fields. It does not prove that any mutation can be transmitted, that the DUT responds, or that a mutation is compliant/noncompliant.",
            "xml_precheck_ok does NOT imply correct Scapy construction or hardware execution.",
            "Output is diagnostic development data; it must not be treated as a final experimental exclusion policy.",
        ],
        "results": summarize(rows),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    with (out / "candidates.jsonl").open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"Seed file: {seeds}")
    print(f"Pairing path: {args.pairing} | resume_from={args.resume_from}")
    print(f"All seed records in source: {summary['all_seed_entries_in_file']}")
    print(f"Candidates in active field loop: {len(rows)}")
    print(f"Scapy introspection: {'SKIPPED/UNAVAILABLE: '+scapy_error if scapy_error else 'AVAILABLE'}")
    for label, counter in (("XML checks", summary["results"]["xml_checks"]),
                           ("Current loop precheck", summary["results"]["precheck_outcomes"]),
                           ("Scapy fields", summary["results"]["scapy_checks"])):
        print(f"\n{label}:")
        for status, count in counter.items():
            print(f"  {status}: {count}")
    print("\nFirst ten candidates with an expected preconstruction error:")
    suspicious = [r for r in rows if r["expected_current_code_exception"]]
    for r in suspicious[:10]:
        print(f"  #{r['candidate_index']}: {r['seed']} | {r['precheck_outcome']} | XML={r['xml_check']} | Scapy={r['scapy_check']}")
    print("\nREAD-ONLY AUDIT COMPLETE (no BLE or LLM calls, no source changes).")
    print(f"REPORT_DIR={out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
