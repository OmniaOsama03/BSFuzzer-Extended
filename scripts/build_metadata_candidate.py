#!/usr/bin/env python3
"""Build a REVIEW-ONLY augmented metadata XML from existing repository files.

Preserves every existing merged.xml packet/field definition. Supplements only
entire missing packet layers required by the current SC and SC Passkey field
mutation paths, using the repository's older `merged copy.xml` as the source.
Does NOT change BSFuzzer configuration, original metadata, fuzz seeds or any
source file. Output directory must not exist and is intended to be outside Git.
Generated XML is a candidate for review, not an approved specification.
"""

from __future__ import annotations

import argparse
import copy
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from audit_mutation_dataset import (
    audit_candidates, check_xml, expand_path, pairing_paths_from_source,
    sha256_file, xml_field_map,
)


def xml_conflicts(original_fields, source_fields):
    conflicts = []
    for layer in sorted(set(original_fields) & set(source_fields)):
        for field in sorted(set(original_fields[layer]) & set(source_fields[layer])):
            old, other = original_fields[layer][field], source_fields[layer][field]
            if old != other:
                conflicts.append({"layer": layer, "field": field,
                                  "preserved_original_bits": old,
                                  "supplement_source_bits": other})
    return conflicts


def analyze(original_path, source_path, seed_path, fuzz_path):
    base_paths = pairing_paths_from_source(fuzz_path.read_text(encoding="utf-8"))
    original_fields = xml_field_map(original_path)
    source_fields = xml_field_map(source_path)
    seeds = json.loads(seed_path.read_text(encoding="utf-8"))
    if not isinstance(seeds, dict) or not all(isinstance(entries, list) for entries in seeds.values()):
        raise ValueError("Expected a dictionary of packet names to seed lists")
    before = {mode: audit_candidates(seeds, base_paths[mode], original_fields)
              for mode in ("sc", "sc_passkey")}
    needed = sorted({row["seed"][1] for rows in before.values() for row in rows
                     if row["xml_check"] == "xml_packet_missing" and isinstance(row["seed"], list)
                     and len(row["seed"]) == 4})
    unavailable = [layer for layer in needed if layer not in source_fields]
    if unavailable:
        raise ValueError(f"Reference XML lacks these required layer definitions: {unavailable}")
    no_field_width = [f"{layer}.{field}" for layer in needed for field, width in source_fields[layer].items()
                      if not isinstance(width, str) or not width.isdecimal() or int(width) <= 0]
    if no_field_width:
        raise ValueError(f"Reference XML has missing/invalid widths: {no_field_width}")
    # Reject duplicate, conflicting definitions within the supplemental XML.
    sroot = ET.parse(source_path).getroot()
    seen = {}
    for packet in sroot.findall(".//packet"):
        layer = packet.get("name")
        if layer not in needed:
            continue
        for field in packet.findall(".//field"):
            key = (layer, field.get("name"))
            node = field.find("field_bit_length")
            value = (node.text or "").strip() if node is not None else None
            if key in seen and seen[key] != value:
                raise ValueError(f"Conflicting supplemental XML definitions for {key}: {seen[key]} vs {value}")
            seen[key] = value
    missing_needed = [layer for layer in needed if not any(p.get("name") == layer for p in sroot.findall(".//packet"))]
    if missing_needed:
        raise ValueError(f"Supplemental XML lacks packet nodes: {missing_needed}")
    return before, needed, original_fields, source_fields, xml_conflicts(original_fields, source_fields)


def build_candidate(original_path, source_path, seed_path, fuzz_path, destination, secondary_path=None):
    before, needed, original_fields, source_fields, conflicts = analyze(
        original_path, source_path, seed_path, fuzz_path)
    secondary_conflicts = []
    if secondary_path is not None:
        if not secondary_path.is_file():
            raise FileNotFoundError(f"Secondary XML absent: {secondary_path}")
        other_fields = xml_field_map(secondary_path)
        for layer in needed:
            if layer not in other_fields:
                continue
            for field, value in source_fields[layer].items():
                if field in other_fields[layer] and other_fields[layer][field] != value:
                    secondary_conflicts.append({
                        "layer": layer, "field": field,
                        "candidate_bits": value,
                        "secondary_source_bits": other_fields[layer][field]
                    })
    if destination.exists():
        raise FileExistsError(f"Refusing to overwrite directory: {destination}")
    if any(not p.is_file() for p in (original_path, source_path, seed_path, fuzz_path)):
        raise FileNotFoundError("Required source file missing")
    original_root = ET.parse(original_path).getroot()
    supplement_root = ET.parse(source_path).getroot()
    original_names = {p.get("name") for p in original_root.findall(".//packet")}
    # Entire packet layers from backup only when entirely absent in original.
    added_nodes = []
    for packet in supplement_root.findall(".//packet"):
        layer = packet.get("name")
        if layer in needed and layer not in original_names:
            original_root.append(copy.deepcopy(packet))
            added_nodes.append(layer)
    if set(added_nodes) != set(needed):
        raise ValueError("Not every missing packet layer was appended")
    # Verify no existing field widths are changed, and newly-needed fields exist.
    augmented_fields = {}
    for packet in original_root.findall(".//packet"):
        layer = packet.get("name")
        fields = augmented_fields.setdefault(layer, {})
        for field in packet.findall(".//field"):
            fld = field.get("name")
            node = field.find("field_bit_length")
            fields.setdefault(fld, (node.text or "").strip() if node is not None else None)
    for layer, fields in original_fields.items():
        for field, width in fields.items():
            if augmented_fields.get(layer, {}).get(field) != width:
                raise AssertionError(f"Existing metadata changed: {layer}.{field}")
    for layer in needed:
        for field, width in source_fields[layer].items():
            if augmented_fields[layer].get(field) != width:
                raise AssertionError(f"Supplement not copied correctly: {layer}.{field}")
    after = {}
    before_counts = {}
    after_counts = {}
    base_paths = pairing_paths_from_source(fuzz_path.read_text(encoding="utf-8"))
    seeds = json.loads(seed_path.read_text(encoding="utf-8"))
    for mode in ("sc", "sc_passkey"):
        after[mode] = audit_candidates(seeds, base_paths[mode], augmented_fields)
        before_counts[mode] = dict(Counter(x["xml_check"] for x in before[mode]))
        after_counts[mode] = dict(Counter(x["xml_check"] for x in after[mode]))
        if len(before[mode]) != len(after[mode]):
            raise AssertionError("Candidate count changed")
        if any(x["xml_check"] in ("xml_packet_missing", "xml_field_missing", "xml_invalid_bit_length") for x in after[mode]):
            raise AssertionError(f"Still missing/invalid metadata for {mode}")
    # No writes until all candidate construction and checks succeed.
    destination.mkdir(parents=True, exist_ok=False)
    output = destination / "merged_augmented_candidate.xml"
    tree = ET.ElementTree(original_root)
    ET.indent(tree, space="  ")
    tree.write(output, encoding="utf-8", xml_declaration=True)
    report = {
        "status": "DEVELOPMENT_CANDIDATE_NOT_ACTIVE",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "original_xml": str(original_path), "original_sha256": sha256_file(original_path),
        "supplement_xml": str(source_path), "supplement_sha256": sha256_file(source_path),
        "seeds": str(seed_path), "seeds_sha256": sha256_file(seed_path),
        "fuzzer_source": str(fuzz_path), "fuzzer_source_sha256": sha256_file(fuzz_path),
        "candidate_xml": str(output), "candidate_sha256": sha256_file(output),
        "secondary_source_xml": str(secondary_path) if secondary_path else None,
        "secondary_source_sha256": sha256_file(secondary_path) if secondary_path else None,
        "supplement_vs_secondary_disagreements": secondary_conflicts,
        "review_required_before_activation": True,
        "added_missing_packet_layers": needed,
        "added_packet_nodes": len(added_nodes),
        "all_existing_layer_field_widths_preserved": True,
        "overlap_conflicts_not_applied": conflicts,
        "static_audit_before": before_counts,
        "static_audit_after": after_counts,
        "notes": [
            "Only absent packet layers required by current field-fuzzing paths were supplemented.",
            "No existing width was replaced. Two conflicting existing Link Layer widths in source XML were NOT imported.",
            "This is a metadata candidate from a repository backup file, NOT independent specification verification.",
            "The optional SMP XML has conflicting widths for key-distribution fields; inspect this report before activation.",
            "A passing XML precheck does not prove Scapy construction, RF transmission, BLE correctness or useful coverage.",
            "Source configuration and original data were NOT modified; review before selecting this file for development fuzzing."
        ],
    }
    (destination / "provenance_and_comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original", type=Path, default=ROOT / "data/sem_seed/merged.xml")
    p.add_argument("--supplement", type=Path, default=ROOT / "data/sem_seed/merged copy.xml")
    p.add_argument("--seeds", type=Path, default=None)
    p.add_argument("--secondary-source", type=Path, default=ROOT / "data/sem_seed/smp_layer.xml", help="Independent repository SMP XML for discrepancy reporting")
    p.add_argument("--fuzzer", type=Path, default=ROOT / "srcs/Test_Seq_Generation/SemFuzz.py")
    p.add_argument("--out", type=Path, default=None, help="New, non-existing directory; default outside Git")
    args = p.parse_args(argv)
    cfg = json.loads((ROOT / "config/semfuzz_config.json").read_text())
    seeds = args.seeds or expand_path(cfg["semfuzz"]["field_seed_file_path"], cfg["llm"]["model_provider"])
    out = args.out or Path.home() / "bsfuzzer_verification" / "xml_candidate" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for path in (args.original, args.supplement, args.secondary_source, seeds, args.fuzzer):
        if not path.is_file():
            p.error(f"Required input does not exist: {path}")
    report = build_candidate(args.original.resolve(), args.supplement.resolve(),
                             seeds.resolve(), args.fuzzer.resolve(), out.expanduser().resolve(), args.secondary_source.resolve())
    print("METADATA CANDIDATE CREATED (NOT ACTIVE)")
    print("Original metadata unchanged; fuzzer configuration unchanged.")
    print("Supplemented missing packet layers:", ", ".join(report["added_missing_packet_layers"]))
    print("Overlapping-field conflicts kept ORIGINAL:", len(report["overlap_conflicts_not_applied"]))
    print("Candidate-vs-other-SMP-XML width disagreements requiring review:", len(report["supplement_vs_secondary_disagreements"]))
    for mode in ("sc", "sc_passkey"):
        print(f"{mode} original statuses: {report['static_audit_before'][mode]}")
        print(f"{mode} candidate statuses: {report['static_audit_after'][mode]}")
    print("CANDIDATE_XML=" + report["candidate_xml"])
    print("REPORT=" + str((out / "provenance_and_comparison.json").resolve()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
