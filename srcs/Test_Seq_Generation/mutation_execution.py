"""Stage 2 execution accounting for the inherited BSFuzzer mutation loop.

No XML or Scapy synthesis occurs here. Missing metadata is a NON-TRANSMITTED
candidate, not a Bluetooth finding. This module contains no hardware calls.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path


@dataclass(frozen=True)
class FieldPreflight:
    ready: bool
    reason: str
    value_bytes: bytes | None = None
    bit_length: int | None = None


def validate_field_mutation(mutation, xml_width):
    """Mirror existing width check; classify invalid inputs without throwing.

    The original code performed bytes.fromhex(value) then checked numeric
    range against the XML field bit length. We preserve that acceptance rule;
    we DO NOT infer replacement widths from Scapy or change mutation values.
    """
    if not (isinstance(mutation, (list, tuple)) and len(mutation) == 4
            and all(isinstance(part, str) for part in mutation)):
        return FieldPreflight(False, "malformed_seed")

    if isinstance(xml_width, str) and xml_width.startswith("Packet not found:"):
        return FieldPreflight(False, "xml_packet_missing")
    if isinstance(xml_width, str) and xml_width.startswith("Field ") and " not found in packet " in xml_width:
        return FieldPreflight(False, "xml_field_missing")
    if isinstance(xml_width, bool):
        return FieldPreflight(False, "xml_invalid_field_width")
    try:
        bits = int(xml_width)
        if bits <= 0:
            return FieldPreflight(False, "xml_invalid_field_width")
    except (TypeError, ValueError, OverflowError):
        return FieldPreflight(False, "xml_invalid_field_width")

    try:
        value_bytes = bytes.fromhex(mutation[3])
    except (TypeError, ValueError):
        return FieldPreflight(False, "mutation_invalid_hex", bit_length=bits)

    if int.from_bytes(value_bytes, byteorder="big") > (2**bits - 1):
        # This skip is part of the existing BSFuzzer width-check behavior.
        return FieldPreflight(False, "mutation_exceeds_xml_width", bit_length=bits)
    return FieldPreflight(True, "ok", value_bytes=value_bytes, bit_length=bits)


def append_execution_event(events_path, *, candidate_index, branch, pairing_type,
                           pairing_step, mutation, status, reason, transmission,
                           error=None):
    """One append-only event per candidate encountered in the active loops.

    Only the separate sidecar is changed. Existing semfuzz result records retain
    their original schema for the oracle and original BSFuzzer validator.
    """
    event = {
        "schema_version": 1,
        "utc_time": datetime.now(timezone.utc).isoformat(),
        "candidate_index": candidate_index,
        "candidate_id": f"{branch}:{candidate_index}",
        "branch": branch,
        "pairing_type": pairing_type,
        "pairing_step": pairing_step,
        "mutation": mutation,
        "status": status,  # executed | skipped | failed | interrupted | excluded_by_resume
        "reason": reason,
        "transmission": transmission,  # not_attempted | attempted | unknown
    }
    if error is not None:
        event["error"] = str(error)[:500]
    path = Path(events_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
    return event
