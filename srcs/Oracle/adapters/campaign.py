"""Read-only evidence bridge for saved integrated Passkey development campaigns.

A projection is a normalized *partial* host-observation trace, not an approved
protocol verdict. No planned prefix is replayed into the observed history. No
packet delivery, complete receive window, peer direction, unique logical packet,
negotiated method or authenticated DUT state is inferred. Hash checks establish
consistency with saved records, not authenticity of the experiment.
"""
from collections import Counter
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re

from ..schema import TRACE_FORMAT, validate_trace
from .campaign_wire import parse_record
from .campaign_exchange import parse_request, parse_post_failure

CAMPAIGN_KIND = "stage338b_original_Fuzz_Session_fuzz_passkey_campaign"
HOST_PENDING = "host_pass_device_evidence_pending"
CORRELATED = "host_pass_esp32_identity_correlated"
UNVERIFIED = "host_pass_identity_unverified"
STATE_KIND = "stage337_exact_original_early_state_development_probe"
FIELD_KINDS = {
    "stage33_3_single_original_seed_development_probe",
    "stage334_explicit_one_original_smp_field_development_probe",
}
PACKETS = {
    "SM_Failed": "pairing_failed_pkt",
    "SM_Random": "pairing_random_pkt",
    "SM_Confirm": "pairing_confirm_pkt",
    "SM_DHKey_Check": "pairing_dhkey_check_pkt",
    "LL_TERMINATE_IND": "ll_terminate_ind_pkt",
    "LL_REJECT_IND": "ll_reject_ind_pkt",
    "LL_REJECT_EXT_IND": "ll_reject_ind_ext_pkt",
}
# Names describe the probe formats, not Bluetooth rule definitions.
FIELD_TARGETS = {
    "request_iocap": ("pairing_request_pkt", "SM_Pairing_Request", "iocap"),
    "request_oob": ("pairing_request_pkt", "SM_Pairing_Request", "oob"),
    "request_authentication": ("pairing_request_pkt", "SM_Pairing_Request", "authentication"),
    "request_key_size": ("pairing_request_pkt", "SM_Pairing_Request", "max_key_size"),
    "request_initiator_keys": ("pairing_request_pkt", "SM_Pairing_Request", "initiator_key_distribution"),
    "request_responder_keys": ("pairing_request_pkt", "SM_Pairing_Request", "responder_key_distribution"),
    "public_key_x": ("pairing_public_key_pkt", "SM_Public_Key", "key_x"),
    "public_key_y": ("pairing_public_key_pkt", "SM_Public_Key", "key_y"),
    "confirm": ("pairing_confirm_pkt", "SM_Confirm", "confirm"),
    "random": ("pairing_random_pkt", "SM_Random", "random"),
    "dhkey_check": ("pairing_dhkey_check_pkt", "SM_DHKey_Check", "dhkey_check"),
    "phase3_identity_irk": ("identity_information_pkt", "SM_Identity_Information", "irk"),
}
DEVICE_EVENT_KINDS = {
    "application_connected", "application_auth_event", "application_disconnected",
    "controller_cleanup_only",
}
SERIAL = "append_only_external_serial_file_operator_configured"
MANUAL = "operator_pasted_line_not_independent_file_capture"


class CampaignEvidenceError(ValueError):
    """Saved evidence is malformed, inconsistent, or unavailable."""


def need(condition, message):
    if not condition:
        raise CampaignEvidenceError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def obj(value, label):
    need(isinstance(value, dict), label + " must be an object")
    return value


def read_object(path):
    return obj(json.loads(path.read_bytes()), str(path.name))


def nonnegative(value):
    return type(value) is int and value >= 0


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def timestamp(value):
    if value is None:
        return None
    need(isinstance(value, str), "timestamp must be a recorded ISO string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise CampaignEvidenceError("invalid recorded timestamp") from exc
    need(parsed.tzinfo is not None and parsed.utcoffset() is not None,
         "recorded timestamp has no timezone")
    return value


def prefix_diagnostics(raw):
    """Preserve safe per-exchange summaries, never invent packet order."""
    if raw is None:
        return None
    need(isinstance(raw, list), "prefix diagnostics must be a list")
    result = []
    for item in raw:
        item = obj(item, "prefix diagnostic")
        need(all(isinstance(item.get(k), str) and item[k] for k in ("step", "expected", "outcome")) and
             number(item.get("elapsed_ms")) and nonnegative(item.get("received_frames")),
             "invalid prefix diagnostic fields")
        result.append({"step": item["step"], "expected": item["expected"],
                       "outcome": item["outcome"], "elapsed_ms": item["elapsed_ms"],
                       "received_frames": item["received_frames"],
                       "observed_layers": scalar_counts(item.get("observed_layers")),
                       "ordered_frame_history_available": False})
    return result


def reference_checkpoints(raw):
    if raw is None:
        return None
    need(isinstance(raw, list), "reference checkpoints must be a list")
    result = []
    for item in raw:
        item = obj(item, "reference checkpoint")
        need(isinstance(item.get("stage"), str) and item["stage"] and number(item.get("elapsed_ms")),
             "invalid reference checkpoint")
        need(not result or item["elapsed_ms"] >= result[-1]["elapsed_ms"],
             "reference checkpoint times reordered")
        result.append({"stage": item["stage"], "elapsed_ms": item["elapsed_ms"],
                       "source": "host_reference_checkpoint_not_packet_timestamp"})
    return result


def scalar_counts(value):
    counts = obj(value, "layer counts")
    need(all(isinstance(k, str) and nonnegative(v) for k, v in counts.items()),
         "invalid layer counts")
    return dict(counts)


def project_observation(raw):
    """Preserve observed frames, not a guessed logical SMP transcript."""
    raw = obj(raw, "observation")
    result = {
        "outcome": raw.get("outcome"), "observation_complete": False,
        "window_max_seconds": None, "window_start_utc": None,
        "window_end_utc": None, "packet_timestamps_available": False,
        "peer_direction_verified": False, "unique_logical_messages_verified": False,
        "received": [], "received_details": [], "frame_observations": [],
    }
    if "oracle_post_failure_v1" in raw:
        need(raw.get("outcome") == "peer_pairing_failed_observed" and "oracle_rx_v1" in raw,
             "post-failure capture without original plaintext failure window")
    if raw.get("outcome") == "encrypted_raw_frames_only_no_smp_verdict":
        need("oracle_rx_v1" not in raw, "plaintext RX capture attached to encrypted observation")
        need(raw.get("decrypted_smp_verified") is False,
             "encrypted raw observation has inconsistent decode claim")
        for name in ("raw_received", "matching_access_address", "decode_error"):
            need(nonnegative(raw.get(name)), "invalid encrypted counter: " + name)
            result[name] = raw[name]
        need(result["matching_access_address"] <= result["raw_received"],
             "encrypted matched count exceeds raw count")
        result["scope"] = "encrypted_raw_only"
        return result
    if "protocol_events" not in raw:
        need("oracle_rx_v1" not in raw, "RX capture without ordered source observation")
        # Confirm-wait diagnostics, for example, are counts, not ordered events.
        result["scope"] = "no_ordered_protocol_events"
        return result
    need(isinstance(raw["protocol_events"], list), "protocol_events must be a list")
    counts = scalar_counts(raw.get("layer_counts"))
    maximum = raw.get("observation_window_max_seconds")
    need(number(maximum) and maximum > 0, "invalid bounded observation duration")
    result["window_max_seconds"] = maximum
    for name in ("raw_frames_received", "active_link_frames_received"):
        need(nonnegative(raw.get(name)), "invalid frame counter: " + name)
        result[name] = raw[name]
    need(len(raw["protocol_events"]) <= result["active_link_frames_received"] <= result["raw_frames_received"],
         "frame observation counters disagree")
    result["scope"] = "host_rx_active_link_frames"
    result["layer_counts"] = counts
    observed_counts = Counter()
    for position, item in enumerate(raw["protocol_events"]):
        item = obj(item, "protocol event")
        layers = item.get("layers")
        need(isinstance(layers, list) and layers and
             all(isinstance(x, str) and x in PACKETS for x in layers) and
             len(set(layers)) == len(layers), "unknown or repeated layer within frame")
        observed_counts.update(layers)
        fields = {}
        if "SM_Failed" in layers:
            reason = item.get("smp_failure_code")
            need(reason is None or type(reason) is int and 0 <= reason <= 255,
                 "invalid recorded SMP failure reason")
            if reason is not None:
                fields["reason"] = reason
        else:
            need("smp_failure_code" not in item, "failure code attached to unrelated frame")
        frame = {"frame_position": position, "layers": list(layers),
                 "direction": "host_rx", "timestamp_utc": None, "fields": fields}
        result["frame_observations"].append(frame)
        # Never invent a sequential ordering within a multiply decoded frame.
        if len(layers) != 1:
            continue
        packet = PACKETS[layers[0]]
        result["received"].append(packet)
        result["received_details"].append({
            "packet": packet, "fields": dict(fields), "source": "campaign_protocol_event",
            "frame_position": position, "direction": "host_rx",
        })
    need(all(counts.get(layer, 0) == observed_counts[layer] for layer in PACKETS),
         "ordered protocol events disagree with layer counts")
    if "oracle_rx_v1" in raw:
        capture = obj(raw["oracle_rx_v1"], "oracle RX capture")
        need(set(capture) == {"records", "capture_errors"} and
             isinstance(capture["records"], list) and nonnegative(capture["capture_errors"]),
             "invalid oracle RX capture envelope")
        need(len(capture["records"]) + capture["capture_errors"] <= result["active_link_frames_received"],
             "RX capture accounting exceeds active-link frames")
        last_index, last_ns, last_legacy = -1, -1, -1
        addresses = set()
        for record in capture["records"]:
            try:
                parsed = parse_record(record)
            except (ValueError, TypeError, KeyError) as exc:
                raise CampaignEvidenceError("invalid oracle RX frame: " + str(exc)) from exc
            need(last_index < record["frame_index"] < result["active_link_frames_received"] and
                 last_ns <= record["elapsed_ns"], "RX frame order/counter mismatch")
            last_index, last_ns = record["frame_index"], record["elapsed_ns"]
            addresses.add(record["active_access_address"])
            legacy_index = record["legacy_event_position"]
            if legacy_index is not None:
                need(last_legacy < legacy_index < len(raw["protocol_events"]) and legacy_index <= record["frame_index"],
                     "RX legacy event index mismatch")
                last_legacy = legacy_index
                legacy = raw["protocol_events"][legacy_index]
                known_layers = {"pairing_failed": "SM_Failed", "pairing_confirm": "SM_Confirm",
                                "pairing_random": "SM_Random", "dhkey_check": "SM_DHKey_Check"}
                expected_layer = known_layers.get(parsed["command"])
                need(expected_layer is not None and legacy["layers"] == [expected_layer],
                     "RX SMP opcode conflicts with legacy decoded event")
                if "reason" in parsed["fields"]:
                    need(legacy.get("smp_failure_code") is None or
                         legacy["smp_failure_code"] == parsed["fields"]["reason"],
                         "RX reason conflicts with legacy decoded event")
        need(len(addresses) <= 1, "multiple access addresses in one observation")
        # Neither frame count nor a host receive clock establishes a logical round.
        result["oracle_rx_v1"] = capture
        if "oracle_post_failure_v1" in raw:
            follow = raw["oracle_post_failure_v1"]
            try:
                parse_post_failure(follow)
            except (ValueError, TypeError, KeyError) as exc:
                raise CampaignEvidenceError("invalid post-failure observation: " + str(exc)) from exc
            need(bool(raw["protocol_events"]) and raw["protocol_events"][-1]["layers"] == ["SM_Failed"],
                 "post-failure capture requires final unambiguous failure event")
            result["oracle_post_failure_v1"] = follow
    return result


def step(index, sent, observation, *, planned_round=None, token_index=None):
    return {"index": index, "sent": sent, "received": observation["received"],
            "received_details": observation["received_details"], "observation_complete": False,
            "send_evidence": "host_driver_returned_not_air_delivery",
            "sent_direction": "host_tx", "planned_round": planned_round,
            "original_token_index": token_index, "observation": observation}



def attach_request(projected_step, envelope, expected_sha):
    """Bind optional host TX bytes to the original serialized-packet hash."""
    try:
        fields = parse_request(envelope, expected_sha)
    except (ValueError, TypeError, KeyError) as exc:
        raise CampaignEvidenceError("invalid request evidence: " + str(exc)) from exc
    projected_step["oracle_request_v1"] = envelope
    return fields


def application_serial_observations(segment, peer, *, starts_on_line):
    """Extract only explicit, uniquely delimited ESP-IDF application observations.

    Auth mode is retained verbatim as a reported flag, not converted to an
    association model. The ESP-IDF failure code is not an SMP wire reason.
    A success callback is not proof of intermediate SMP states or key usage.
    """
    out = {"segment_sha256": sha(segment), "connected_reported": None,
           "disconnected_reported": None, "pairing_result_reported": None,
           "auth_mode_reported": None, "esp_idf_failure_code_reported": None,
           "source_line_numbers_in_segment": {}, "reason": None}
    try:
        text = segment.decode("utf-8")
    except UnicodeDecodeError:
        out["reason"] = "serial segment is not complete UTF-8"
        return out
    lines = text.splitlines(keepends=True)
    # Exclude boundary fragments, but preserve line offsets in the source segment.
    indexed = [(i + 1, line.rstrip("\r\n")) for i, line in enumerate(lines)
               if (i != 0 or starts_on_line) and line.endswith("\n")]
    mac = r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"
    connected = re.compile(r"\bSEC_GATTS_DEMO:\s*Connected,\s*conn_id\s+\d+,\s*remote\s+(" + mac + r")\b", re.I)
    auth = re.compile(r"\bSEC_GATTS_DEMO:\s*Authentication complete,\s*addr_type\s+\d+,\s*addr\s+(" + mac + r")\b", re.I)
    disconnected = re.compile(r"\bSEC_GATTS_DEMO:\s*Disconnected,\s*remote\s+(" + mac + r")\b", re.I)
    success = re.compile(r"\bSEC_GATTS_DEMO:\s*Pairing successfully,\s*auth_mode\s+(ESP_LE_AUTH_REQ_[A-Z0-9_]+)\b")
    failed = re.compile(r"\bSEC_GATTS_DEMO:\s*Pairing failed,\s*reason\s+0x([0-9a-fA-F]{1,8})\b", re.I)
    starts = [(i, m.group(1).lower()) for i, line in indexed if (m := connected.search(line))]
    if len(starts) != 1 or starts[0][1] != peer.lower():
        out["reason"] = "no unique same-central Connected line in bounded serial segment"
        return out
    first = starts[0][0]
    out["connected_reported"] = True
    out["source_line_numbers_in_segment"]["connected"] = first
    section = [(i, line) for i, line in indexed if i > first]
    ends = [(i, m.group(1).lower()) for i, line in section if (m := disconnected.search(line))]
    if len(ends) > 1 or ends and ends[0][1] != peer.lower():
        out["reason"] = "ambiguous disconnect identity"
        return out
    if ends:
        out["disconnected_reported"] = True
        out["source_line_numbers_in_segment"]["disconnected"] = ends[0][0]
        section = [(i, line) for i, line in section if i < ends[0][0]]
    callbacks = [(i, m.group(1).lower()) for i, line in section if (m := auth.search(line))]
    outcomes = [(i, "reported_success", m.group(1)) for i, line in section if (m := success.search(line))]
    outcomes += [(i, "reported_failure", m.group(1)) for i, line in section if (m := failed.search(line))]
    if (len(callbacks) == 1 and callbacks[0][1] == peer.lower() and len(outcomes) == 1
            and callbacks[0][0] < outcomes[0][0]):
        i, value, detail = outcomes[0]
        out["pairing_result_reported"] = value
        out["source_line_numbers_in_segment"].update(auth_callback=callbacks[0][0], pairing_result=i)
        if value == "reported_success":
            out["auth_mode_reported"] = detail
        else:
            out["esp_idf_failure_code_reported"] = int(detail, 16)
    else:
        out["reason"] = "no unique ordered same-central authentication callback and explicit result"
    return out


def identity_evidence(event, probe, mode):
    """Retain recorded identity evidence, not successful authentication."""
    if event["status"] != CORRELATED:
        need(mode != "manual", "manual campaign cannot claim unverified terminal host pass")
        need(event.get("device_identity_evidence") is None,
             "uncorrelated event carries identity evidence")
        return {"recorded_identity_correlation": False, "event_kind": None,
                "source": None, "authentication_success_verified": False}
    evidence = obj(event.get("device_identity_evidence"), "device identity evidence")
    review = obj(event.get("review"), "identity review")
    host = probe.get("central_address_for_esp32_correlation")
    peer = evidence.get("device_observed_central_address")
    need(isinstance(host, str) and re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", host)
         and isinstance(peer, str) and host.lower() == peer.lower(), "recorded device address mismatch")
    need(review.get("host_mechanism") == "PASS" and review.get("device_address_correlation") == "MATCH",
         "missing host and identity review gates")
    kind = evidence.get("event_kind")
    source = evidence.get("device_log_verified_by")
    need(kind in DEVICE_EVENT_KINDS, "unknown device event kind")
    need((mode == "serial_file" and source == SERIAL) or (mode == "manual" and source == MANUAL),
         "device evidence provenance contradicts campaign mode")
    line = evidence.get("original_esp32_line")
    patterns = {
        "application_connected": r"\bSEC_GATTS_DEMO:\s+Connected,.*?\bremote\s+",
        "application_auth_event": r"\bSEC_GATTS_DEMO:\s+Authentication complete,.*?\baddr\s+",
        "application_disconnected": r"\bSEC_GATTS_DEMO:\s+Disconnected,\s+remote\s+",
        "controller_cleanup_only": r"\bBT_BTM:\s+Deleting unpaired device\s+",
    }
    need(isinstance(line, str) and re.search(patterns[kind] + re.escape(peer) + r"\b", line, re.I),
         "saved device line contradicts recorded classification or identity")
    result = {"recorded_identity_correlation": True, "event_kind": kind,
              "source": source, "authentication_success_verified": False,
              "independent_serial_bytes_rechecked": False}
    if source == SERIAL:
        start, end = evidence.get("log_offset_before_case"), evidence.get("log_size_at_review")
        need(nonnegative(start) and nonnegative(end) and start <= end and end-start <= 2_000_000,
             "invalid serial evidence byte bounds")
        result.update({"log_offset_before_case": start, "log_size_at_review": end})
        # The saved case review already matched identity. Recheck exact saved line
        # against the original bytes when the operator's file still exists.
        path = evidence.get("source_log_path")
        line = evidence.get("original_esp32_line")
        need(isinstance(path, str) and path and isinstance(line, str) and line,
             "missing serial source or saved line")
        source_path = Path(path)
        if source_path.is_file():
            need(source_path.stat().st_size >= end, "serial log truncated since review")
            with source_path.open("rb") as handle:
                if start:
                    handle.seek(start-1)
                    starts_on_line = handle.read(1) == b"\n"
                else:
                    starts_on_line = True
                handle.seek(start)
                segment = handle.read(end-start)
            need(len(segment) == end-start and line.strip() in
                 [x.strip() for x in segment.decode("utf-8", errors="replace").splitlines()],
                 "saved identity line absent from recorded serial byte range")
            result["independent_serial_bytes_rechecked"] = True
            result["application_observations"] = application_serial_observations(
                segment, peer, starts_on_line=starts_on_line)
    return result


# Must stay identical to scripts/run_stage337_state.peer_terminated_partial_path
# (a regression test compares both on the same fixtures). Duplicated so the
# oracle adapter does not import the BLE launcher and its path-dependent imports.
CONTINUE_RECORD_PARTIAL = "continue_record_partial"


def peer_terminated_partial_state_path(trace, tokens):
    sent = trace.get("sent_step_count")
    steps = trace.get("steps")
    if trace.get("status") != "stopped_on_peer_termination_or_pairing_failure" or type(sent) is not int:
        return False
    if not (1 <= sent < len(tokens)) or not isinstance(steps, list) or len(steps) != sent:
        return False
    if trace.get("unsent_suffix") != list(tokens[sent:]):
        return False
    last = steps[-1] if steps else {}
    obs = last.get("observation") if isinstance(last, dict) else None
    outcome = str(obs.get("outcome", "")) if isinstance(obs, dict) else ""
    terminal = (outcome in ("peer_pairing_failed_observed", "peer_disconnected_observed") or
                "terminated" in outcome or "disconnected" in outcome)
    return terminal and trace.get("stop_reason") == outcome


def project_probe(case, event, probe, plan, source_name, mode, plan_hash):
    need(plan.get("schema_version") == 1, "unrecognized probe plan schema")
    need(probe.get("air_delivery") == "not_proven" and probe.get("spec_validation") == "not_evaluated",
         "unexpected delivery or compliance claim in source probe")
    steps = []
    mutation = None
    duration = event.get("probe_duration_ms")
    need(duration is None or number(duration), "invalid recorded probe duration")
    meta = {"pairing_type": "sc_passkey", "negotiated_pairing_method": None,
            "configured_host_role": "central", "configured_dut_role": "peripheral",
            "peer_direction_verified": False, "history_complete": False,
            "evaluation_ready": False, "air_delivery_verified": False,
            "case_started_utc": timestamp(event.get("started_utc")), "probe_completed_utc": timestamp(probe.get("completed_utc")),
            "probe_duration_ms": duration, "probe_status": probe.get("status"),
            "probe_sha256": event["probe_result_sha256"], "plan_sha256_at_read": plan_hash,
            "plan_hash_was_frozen_in_campaign_event": False,
            "device_identity": identity_evidence(event, probe, mode),
            "host_checkpoints": {}, "limitations": ["partial_history", "no_complete_observation_window",
                "no_per_packet_timestamps", "no_unique_message_or_round_inference", "no_verified_peer_direction"]}
    if case.get("kind") == "original_state_early":
        need(plan.get("kind") == STATE_KIND and
             plan.get("state_seed_index_1_based") == case.get("state_seed_index_1_based"),
             "state plan differs from selected case")
        tokens = plan.get("original_tokens")
        need(isinstance(tokens, list) and tokens and all(isinstance(x, str) and x for x in tokens),
             "invalid state token plan")
        ready = obj(event.get("readiness"), "state readiness")
        need(ready.get("original_state_index") == case.get("state_seed_index_1_based") and
             ready.get("original_tokens") == tokens and probe.get("original_tokens") == tokens,
             "state token plan, preflight and probe disagree")
        # Supplementary (Stage 5.6) policy only: a peer-terminated partial path
        # is a recorded device observation. The frozen default is unchanged.
        partial = ((plan.get("policy") or {}).get("state_probe_policy") == CONTINUE_RECORD_PARTIAL and
                   probe.get("state_probe_policy") == CONTINUE_RECORD_PARTIAL and
                   probe.get("stop_on_inconclusive_state") is False and
                   peer_terminated_partial_state_path(probe, tokens))
        if partial:
            sent = probe["sent_step_count"]
            meta["limitations"].append("state_path_partial_peer_terminated_unsent_suffix_recorded")
        else:
            need(probe.get("status") == "all_original_tokens_sent_host_only" and
                 type(probe.get("sent_step_count")) is int and probe["sent_step_count"] == len(tokens) and probe.get("unsent_suffix") == [],
                 "state probe not fully executed on host")
            sent = len(tokens)
        records = probe.get("steps")
        need(isinstance(records, list) and len(records) == sent, "state step count mismatch")
        for i, item in enumerate(records):
            item = obj(item, "state step")
            need(type(item.get("token_index")) is int and item["token_index"] == i and
                 item.get("original_token") == tokens[i] and
                 item.get("driver_send_attempted") is True and item.get("driver_send_returned") is True and
                 is_digest(item.get("serialized_sha256")), "inconsistent state step identity or send record")
            steps.append(step(i, tokens[i].removeprefix("smp_"),
                              project_observation(item.get("observation")), token_index=i))
            if "oracle_request_v1" in item:
                need(tokens[i] == "smp_pairing_request_pkt", "request capture on unrelated state token")
                attach_request(steps[-1], item["oracle_request_v1"], item["serialized_sha256"])
        original = obj(plan.get("original_seed_unmodified"), "original state seed")
        target = original.get("packet_name")
        need(isinstance(target, str) and target, "state seed has no target label")
        mutation = {"kind": "state", "packet": target.removeprefix("smp_"), "step": None}
    elif case.get("kind") == "field":
        target = case.get("target")
        need(plan.get("kind") in FIELD_KINDS and target in FIELD_TARGETS and plan.get("target") == target and
             plan.get("round_1_based") == case.get("round_1_based"), "field plan differs from selected case")
        ready = obj(event.get("readiness"), "field readiness")
        need(ready.get("target") == target and ready.get("round") == case.get("round_1_based") and
             ready.get("original_seed_index") == case.get("seed_index_1_based") and
             ready.get("continuation") == case.get("continuation", "stop"),
             "field readiness differs from selected case")
        if "original_seed_index_1_based" in plan:
            need(plan["original_seed_index_1_based"] == case.get("seed_index_1_based"), "probe seed index mismatch")
        original = plan.get("original_mutation")
        packet, layer, field = FIELD_TARGETS[target]
        need(isinstance(original, list) and len(original) == 4 and original[:3] == [packet, layer, field]
             and isinstance(original[3], str), "field plan has unexpected mutation identity")
        try:
            raw_seed = bytes.fromhex(original[3])
        except ValueError as exc:
            raise CampaignEvidenceError("invalid saved mutation hex") from exc
        need(bool(raw_seed) and re.fullmatch(r"[0-9a-fA-F]+", original[3]), "empty or noncanonical saved mutation hex")
        need(probe.get("mutation_transmission") == "attempted" and probe.get("driver_send_returned") is True,
             "missing field mutation driver-send record")
        rounds = probe.get("prefix_verified_rounds")
        need(nonnegative(rounds) and rounds <= 20, "invalid host verified round count")
        planned = case.get("round_1_based")
        need((target in ("confirm", "random") and type(planned) is int and 1 <= planned <= 20)
             or (target not in ("confirm", "random") and planned is None), "invalid planned round")
        expected = 20 if target in ("dhkey_check", "phase3_identity_irk") else (planned-1 if planned else 0)
        need(rounds == expected, "recorded host round count differs from selected context")
        meta["host_checkpoints"]["prefix_verified_rounds_reported"] = rounds
        meta["planned_injection_round"] = planned
        diagnostics = probe.get("prefix_receive_diagnostics", probe.get("receive_diagnostics"))
        meta["host_checkpoints"]["prefix_receive_diagnostics"] = prefix_diagnostics(diagnostics)
        meta["host_checkpoints"]["prefix_history_reconstructed"] = False
        if "oracle_prefix_exchange_v1" in probe:
            # The strict host prefix can supply exact request/response bytes,
            # not delivery, negotiated outcome, or a complete protocol history.
            prefix_exchange = obj(probe["oracle_prefix_exchange_v1"], "prefix feature exchange")
            need(set(prefix_exchange) == {"request", "serialized_sha256", "response"} and
                 not target.startswith("request_"), "unexpected prefix feature exchange")
            try:
                prefix_fields = parse_request(prefix_exchange["request"], prefix_exchange["serialized_sha256"])
                response = parse_record(prefix_exchange["response"])
                need(prefix_fields is not None and response["command"] == "pairing_response" and
                     response["full_frame_hash_rechecked"] and bool(response["fields"]) and
                     prefix_exchange["response"]["active_access_address"] == prefix_exchange["request"]["record"]["active_access_address"],
                     "invalid prefix feature exchange")
            except (ValueError, TypeError, KeyError) as exc:
                raise CampaignEvidenceError("invalid prefix exchange: " + str(exc)) from exc
            exchanges = [d for d in (diagnostics or []) if d.get("step") == "pairing_request_pkt"]
            need(len(exchanges) == 1 and exchanges[0].get("outcome") == "expected_received" and
                 exchanges[0].get("observed_layers", {}).get("SM_Pairing_Response") == 1 and
                 type(exchanges[0].get("received_frames")) is int and
                 0 <= prefix_exchange["response"]["frame_index"] < exchanges[0]["received_frames"],
                 "prefix exchange lacks unique recorded response")
            meta["oracle_prefix_exchange_v1"] = prefix_exchange
        meta["host_checkpoints"]["reference_checkpoints"] = reference_checkpoints(probe.get("reference_events"))
        if target == "phase3_identity_irk":
            details = obj(probe.get("mutation_evidence"), "phase3 mutation evidence")
            need(details.get("mutated_irk_sha256") == sha(raw_seed), "phase3 seed hash mismatch")
            for key in ("responder_dhkey_verified", "encryption_verified"):
                need(probe.get(key) is True, "host review contradicts checkpoint: " + key)
                meta["host_checkpoints"][key + "_reported"] = probe[key]
            # An encrypted observation may cover more than one send. It is not
            # assigned to the first send when a followup was performed.
            encrypted = project_observation(probe.get("observation"))
            need(encrypted["scope"] == "encrypted_raw_only", "unexpected phase3 decoded observation")
            meta["phase3_raw_observation"] = encrypted
            steps.append(step(0, packet, project_observation({})))
            if case.get("continuation") == "one_original_identity_address":
                follow = obj(probe.get("phase3_identity_address_followup_evidence"), "phase3 continuation")
                need(probe.get("status") == "phase3_mutation_and_address_sent_host_only" and
                     follow.get("transmission") == "attempted" and follow.get("driver_send_returned") is True and
                     follow.get("encrypted_once") is True, "missing phase3 continuation record")
                steps.append(step(1, "identity_address_information_pkt", project_observation({})))
            else:
                need(case.get("continuation", "stop") == "stop" and
                     probe.get("status") == "phase3_mutation_sent_host_only", "unexpected phase3 continuation")
        else:
            need(probe.get("status") == "observation_recorded", "field probe observation unfinished")
            details = obj(probe.get("packet_verification"), "field packet verification")
            need(details.get("mutation_field_sha256") == sha(raw_seed) and
                 details.get("smp_payload_exact_seed_verified") is True, "serialized seed hash or verification mismatch")
            observation = obj(probe.get("observation"), "field observation")
            if observation.get("mode") == "explicit_confirm_then_original_random_one_step":
                need(target == "confirm" and case.get("continuation") == "one_original_random",
                     "unexpected confirm continuation")
                need(observation.get("reference_random_driver_send_returned") is True and
                     observation.get("reference_random_transmission") == "attempted",
                     "missing followup send record")
                # The first wait has only aggregate counts, not ordered packets.
                wait = project_observation({})
                wait["scope"] = "confirm_wait_aggregate_only"
                wait["layer_counts"] = scalar_counts(observation.get("layer_counts_during_confirm_wait"))
                steps.append(step(0, packet, wait, planned_round=planned))
                steps.append(step(1, "pairing_random_pkt", project_observation(
                    observation.get("after_reference_random_observation")), planned_round=planned))
            else:
                need(case.get("continuation", "stop") == "stop", "planned continuation missing from probe")
                steps.append(step(0, packet, project_observation(observation), planned_round=planned))
            if "oracle_request_v1" in probe:
                need(target.startswith("request_") and len(steps) == 1,
                     "request capture on unrelated field probe")
                fields = attach_request(steps[0], probe["oracle_request_v1"], details.get("serialized_frame_sha256"))
                if fields is not None:
                    need(type(fields.get(field)) is int and bytes([fields[field]]) == raw_seed,
                         "captured request differs from original mutation bytes")
        mutation = {"kind": "field", "packet": packet, "layer": layer, "field": field,
                    "value": original[3], "step": 0}
    else:
        raise CampaignEvidenceError("unsupported saved campaign case kind")
    if "oracle_timeline_v1" in probe:
        from .campaign_timeline import validate_journal
        try:
            timeline = validate_journal(probe["oracle_timeline_v1"])
        except (ValueError, TypeError, KeyError) as exc:
            raise CampaignEvidenceError("invalid timeline: " + str(exc)) from exc
        # A malformed journal cannot contribute a verdict; the raw probe hash
        # and original artifact checks still bind all projected observations.
        meta["oracle_timeline_v1"] = timeline
        # Bind the target send(s) to the independently saved serialized frame
        # digests. The timeline may not select a different test as its target.
        if case.get("kind") == "original_state_early":
            meta["oracle_timeline_target_hashes"] = [item["serialized_sha256"] for item in probe["steps"]]
        elif target != "phase3_identity_irk":
            value = probe["packet_verification"].get("serialized_frame_sha256")
            meta["oracle_timeline_target_hashes"] = [value] if is_digest(value) else []
        else:
            meta["oracle_timeline_target_hashes"] = []
    trace = {"trace_format": TRACE_FORMAT,
             "source": {"file": source_name, "kind": "campaign_probe", "line": event["case_number"]},
             "metadata": meta, "mutation": mutation, "steps": steps}
    errors = validate_trace(trace)
    need(not errors, "invalid trace projection: " + "; ".join(errors))
    return trace


def read_campaign(folder):
    """Check accounting and source consistency; emit one row per scheduled case.

    No files are written and no BLE/LLM imports are required. Stopped or unsent
    cases are retained in the report but never projected as successful runs.
    """
    folder = Path(folder).expanduser().resolve()
    snapshot = read_object(folder / "manifest_snapshot.json")
    summary = read_object(folder / "summary.json")
    need(snapshot.get("kind") == CAMPAIGN_KIND and snapshot.get("schema_version") == 1 and
         snapshot.get("dispatcher") == "Fuzz_Session.fuzz" and summary.get("fuzz_session_invoked") is True,
         "unsupported or incomplete integrated campaign")
    manifest = obj(snapshot.get("manifest"), "manifest")
    cases = manifest.get("cases")
    need(manifest.get("schema_version") == 2 and isinstance(cases, list) and cases and
         all(isinstance(x, dict) for x in cases), "invalid manifest cases")
    digest = snapshot.get("manifest_sha256")
    need(is_digest(digest) and summary.get("manifest_sha256") == digest, "manifest digest disagreement")
    original_path = snapshot.get("manifest_path")
    need(isinstance(original_path, str) and original_path, "missing manifest source path")
    original = Path(original_path)
    manifest_rechecked = original.is_file()
    if manifest_rechecked:
        raw = original.read_bytes()
        need(sha(raw) == digest and json.loads(raw) == manifest, "original manifest differs from snapshot")
    mode = snapshot.get("stage339_evidence_mode", "manual")
    need(mode in ("manual", "host_only", "serial_file") and summary.get("stage339_evidence_mode", "manual") == mode,
         "inconsistent campaign evidence mode")
    need(summary.get("air_delivery") == "NOT_PROVEN" and summary.get("coverage") == "NOT_COMPUTED" and
         summary.get("spec_verdict") == "NOT_EVALUATED", "unexpected campaign claims")
    event_bytes = (folder / "events.jsonl").read_bytes()
    groups = {}
    last_case = 0
    for line in event_bytes.splitlines():
        if not line.strip():
            continue
        event = obj(json.loads(line), "campaign event")
        i = event.get("case_number")
        need(type(i) is int and 1 <= i <= len(cases), "invalid event case index")
        need(i in (last_case, last_case+1), "events reordered or case gap")
        need(event.get("selected_case") == cases[i-1] and event.get("kind") == cases[i-1].get("kind"),
             "event differs from selected manifest case")
        groups.setdefault(i, []).append(event)
        last_case = i
    rows = []
    host_count = linked_count = unverified_count = stops = 0
    seen_probes = set()
    for i, case in enumerate(cases, 1):
        records = groups.get(i, [])
        row = {"case_number": i, "selected_case": case, "status": "NOT_STARTED", "trace": None}
        if not records:
            rows.append(row)
            continue
        statuses = [e.get("status") for e in records]
        need(statuses in (["started", "STOP"], ["started", HOST_PENDING, "STOP"],
                          ["started", HOST_PENDING, CORRELATED], ["started", HOST_PENDING, UNVERIFIED]),
             "invalid or unfinished event sequence for case %d" % i)
        end = records[-1]
        row["status"] = end["status"]
        need(timestamp(records[0].get("started_utc")) is not None, "missing case start timestamp")
        need(all(e.get("started_utc") == records[0].get("started_utc") for e in records),
             "case timestamp changes across event records")
        if end["status"] == "STOP":
            stops += 1
            need(i == last_case and isinstance(end.get("failure_reason"), str) and end["failure_reason"],
                 "stop must terminate the recorded campaign")
        if HOST_PENDING in statuses:
            host_count += 1
            pending = records[1]
            need(obj(pending.get("host_review"), "host review").get("host_mechanism") == "PASS" and
                 type(pending.get("probe_exit_code")) is int and pending["probe_exit_code"] == 0,
                 "missing successful host mechanism review")
            probe_path = pending.get("probe_result_path")
            need(isinstance(probe_path, str) and probe_path, "missing saved probe path")
            path = Path(probe_path).expanduser().resolve()
            need(path.name == "probe_result.json" and folder.parent in path.parents and
                 path not in seen_probes, "unexpected or reused probe path")
            seen_probes.add(path)
            raw = path.read_bytes()
            expected = pending.get("probe_result_sha256")
            need(is_digest(expected) and sha(raw) == expected and end.get("probe_result_sha256") == expected and
                 end.get("probe_result_path") == probe_path and end.get("host_review") == pending["host_review"] and
                 end.get("readiness") == pending.get("readiness"),
                 "probe digest, path or host review disagreement")
            row["probe_sha256"] = expected
            if end["status"] != "STOP":
                probe = obj(json.loads(raw), "probe result")
                plan_raw = (path.parent / "plan.json").read_bytes()
                plan = obj(json.loads(plan_raw), "probe plan")
                row["trace"] = project_probe(case, end, probe, plan, folder.name, mode, sha(plan_raw))
        linked_count += int(end["status"] == CORRELATED)
        unverified_count += int(end["status"] == UNVERIFIED)
        rows.append(row)
    expected_counts = {"total_requested": len(cases), "cases_started": len(groups),
                       "cases_host_pass": host_count, "cases_device_identity_correlated": linked_count,
                       "not_started": len(cases)-len(groups)}
    if "cases_host_pass_identity_unverified" in summary or unverified_count:
        expected_counts["cases_host_pass_identity_unverified"] = unverified_count
    need(all(type(summary.get(k)) is int and summary[k] == v for k, v in expected_counts.items()),
         "campaign summary counters disagree with event records")
    need(type(summary.get("stopped")) is bool and stops == int(summary["stopped"]), "stop accounting mismatch")
    need(stops or len(groups) == len(cases), "unfinished campaign without recorded stop")
    return {"campaign_evidence_format": "0.1", "campaign": folder.name,
            "manifest_sha256": digest, "original_manifest_rechecked": manifest_rechecked,
            "events_sha256": sha(event_bytes), "counts": expected_counts,
            "stopped": summary["stopped"], "projected_traces": sum(r["trace"] is not None for r in rows),
            "evaluation_ready": False, "cases": rows}
