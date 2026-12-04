"""Fail-closed prerequisite replay for the *extended* SC Passkey Entry fuzzer.

Stage 3.1 intentionally ends before encrypted Phase 3. This code neither changes
BSFuzzer's mutation generation nor claims that pairing/bonding is complete.
"""


class PasskeySetupError(RuntimeError):
    """An unmutated prerequisite failed; do not inject the target mutation."""

    def __init__(self, reason, stage, rounds_verified=0):
        self.reason = reason
        self.stage = stage
        self.rounds_verified = rounds_verified
        super().__init__(f"{reason} at {stage}, verified_rounds={rounds_verified}")


SUPPORTED_LAST_TOKEN = "smp_pairing_dhkey_check_pkt"


def verify_prefix(prefix, canonical):
    """Accept only exact chronological prefixes, and no encrypted Phase 3 yet."""
    prefix = list(prefix)
    canonical = list(canonical)
    if prefix != canonical[:len(prefix)]:
        raise PasskeySetupError("noncanonical_prerequisite_sequence", "before_connection")
    # Stage 3.2 will add encrypted pairing/key distribution. Fail closed now.
    max_len = canonical.index(SUPPORTED_LAST_TOKEN) + 1
    if len(prefix) > max_len:
        raise PasskeySetupError("encrypted_phase_not_supported_in_stage3_1", "before_connection")
    return prefix


def _valid_octets(value, length):
    return isinstance(value, (bytes, bytearray)) and len(value) == length


# Only the unmutated Stage 3.2 reference flow enables strict receive waits.
# Stage 3.1 mutation replay and BSFuzzer's Just Works transport are untouched.
_EXPECTED_SMP = {
    "pairing_request_pkt": "SM_Pairing_Response",
    "pairing_public_key_pkt": "SM_Public_Key",
    "pairing_confirm_pkt": "SM_Confirm",
    "pairing_random_pkt": "SM_Random",
    "pairing_dhkey_check_pkt": "SM_DHKey_Check",
}


def send_and_wait_for_passkey_response(sul, name, *, timeout_seconds):
    """Send one *unmutated* SMP message, then await its exact peer reply.

    The inherited generic packet_send_received stops when it sees unrelated
    BLE traffic. That is inappropriate for a complete Passkey Entry handshake.
    Here every received radio frame goes through the *existing* packet handler;
    only the expected SMP response permits progress. Never resend a packet
    merely because its response is delayed, and never fabricate a response.

    This function is opt-in to Stage 3.2 only, not used by the mutation loop.
    """
    import time
    from collections import Counter
    from scapy.layers.bluetooth4LE import BTLE

    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if name not in _EXPECTED_SMP:
        raise ValueError("not a supported unmutated SMP exchange: " + name)
    expected = _EXPECTED_SMP[name]
    pc = sul.packet_construction
    if pc.encrypted or pc.ll_enc.ll_encryption:
        raise PasskeySetupError("smp_prefix_must_be_unencrypted", name)

    # get_packet() calls the inherited SM send handler, computing fresh f4/f6
    # values and recording the actual Pairing Request bytes exactly once.
    tx_packet = sul.get_packet(name)
    if tx_packet is None or isinstance(tx_packet, list):
        raise PasskeySetupError("could_not_construct_smp_packet", name)
    if name == "pairing_request_pkt" and not tx_packet.haslayer("SM_Pairing_Request"):
        raise PasskeySetupError("invalid_pairing_request_packet", name)
    # Use the existing controller driver to send the frame ONCE. The standard
    # helper would also work for TX but would return on any incidental RX.
    # Optional capture of the actual unmutated feature exchange. Do not add
    # receives or transmissions, retain key material, or alter the prefix.
    import os
    capture = None
    if name == 'pairing_request_pkt' and os.environ.get('BSFUZZ_ORACLE_RX_CAPTURE') == '1':
        from BSFuzz.srcs.Oracle.adapters.campaign_exchange import capture_request
        from BSFuzz.srcs.Oracle.adapters.campaign_wire import record_rx
        from scapy.compat import raw
        import hashlib
        try:
            envelope = capture_request(tx_packet, sul)
            if envelope and envelope['record'] is not None:
                capture = {'request': envelope,
                           'serialized_sha256': hashlib.sha256(raw(tx_packet)).hexdigest()}
        except Exception:
            capture = None
    sul.driver.send(tx_packet)
    started = time.monotonic()
    deadline = started + timeout_seconds
    seen = Counter()
    received_any = 0

    def record(outcome):
        sul.passkey_reference_rx_stats.append({
            'step': name, 'expected': expected,
            'elapsed_ms': round((time.monotonic() - started) * 1000, 3),
            'received_frames': received_any,
            'observed_layers': dict(seen),
            'outcome': outcome,
        })

    while time.monotonic() < deadline:
        data = sul.driver.raw_receive()
        if not data:
            continue
        try:
            packet = BTLE(data)
        except Exception as exc:
            # Badly decoded bytes are diagnostic, not proof of peer response.
            seen['decode_error'] += 1
            continue
        # The dongle also observes advertising traffic; never credit another
        # connection's packets toward this authentication exchange.
        if getattr(packet, 'access_addr', None) != pc.access_address:
            seen['other_access_address'] += 1
            continue
        received_any += 1
        sul.passkey_reference_rx_packets.append(packet)
        for layer in ("SM_Pairing_Response", "SM_Public_Key", "SM_Confirm",
                      "SM_Random", "SM_DHKey_Check", "SM_Failed",
                      "LL_TERMINATE_IND"):
            if packet.haslayer(layer):
                seen[layer] += 1
        # Capture the received response before the existing handler can alter
        # any context. This is a host-side observation, not a verdict.
        if capture is not None and packet.haslayer(expected):
            try:
                response = record_rx(data, packet, sul.driver, pc, received_any - 1,
                                     int((time.monotonic() - started) * 1e9))
                if response is not None and response['code'] == 2 and response['safe_sdu_hex'] is not None:
                    sul.oracle_prefix_exchange_v1 = {**capture, 'response': response}
            except Exception:
                # Missing evidence must not influence protocol execution.
                pass
        # Process the RX through the inherited SM/LL handlers BEFORE deciding
        # whether this response satisfies the protocol prerequisite.
        pc.receive_packet_handler(packet)
        if packet.haslayer("SM_Failed"):
            record("peer_pairing_failed")
            raise PasskeySetupError("peer_pairing_failed", name,
                                   sul.passkey_progress.get('verified_rounds', 0))
        if packet.haslayer("LL_TERMINATE_IND"):
            record("peer_disconnected")
            raise PasskeySetupError("peer_disconnected", name,
                                   sul.passkey_progress.get('verified_rounds', 0))
        if packet.haslayer(expected):
            record("expected_received")
            return expected

    record("timed_out")
    raise PasskeySetupError("timeout_waiting_" + expected.lower(), name,
                           sul.passkey_progress.get('verified_rounds', 0))


def replay_passkey_prefix(sul, prefix, canonical):
    """Connect once; replay exactly the required *unmutated* prefix once.

    Never mistake a missing peer response or mismatched f4 confirmation for a
    legitimate mutation response. Explicitly leave any mutated target to the
    caller, which invokes packet_send_received_fuzz separately.
    """
    prefix = verify_prefix(prefix, canonical)
    sul.oracle_prefix_exchange_v1 = None  # never reuse an earlier connection
    sul.passkey_progress = {
        "phase": "before_connection", "verified_rounds": 0,
        "dhkey_check_verified": False, "bonding_verified": False,
    }
    if getattr(sul, "passkey_strict_receive", False):
        sul.passkey_reference_rx_packets = []
        sul.passkey_reference_rx_stats = []
    sul.pre()  # SUL.pre() must establish connection only for Passkey Entry.
    from BSFuzz.srcs.Oracle.adapters.campaign_timeline import begin, mark
    begin(sul)
    sul.passkey_progress["phase"] = "connected"
    outputs = []

    for token in prefix:
        name = token.removeprefix("smp_")
        sm = sul.packet_construction.sm
        if name == "pairing_confirm_pkt":
            sm.peer_confirm = None  # prevent stale data from a previous round
        old_count = len(sm.peer_confirm_ok)
        old_round = sm.passkey_round

        if getattr(sul, "passkey_strict_receive", False) and name in _EXPECTED_SMP:
            output = send_and_wait_for_passkey_response(
                sul, name, timeout_seconds=sul.passkey_response_timeout_seconds)
        else:
            output = sul.step(name)  # unchanged Stage 3.1 mutation prefix
        outputs.append(output)

        progress = sul.passkey_progress
        if name == "pairing_request_pkt":
            if not _valid_octets(sm.prsp, 7):
                raise PasskeySetupError("missing_pairing_response", "pairing_request", progress["verified_rounds"])
            progress["phase"] = "pairing_response_received"
        elif name == "pairing_public_key_pkt":
            own = sm.ecckey_dict
            if (not _valid_octets(sm.device_public_key_x, 32)
                    or not _valid_octets(sm.device_public_key_y, 32)
                    or not isinstance(own, dict)
                    or not _valid_octets(own.get("public_key_x"), 32)
                    or not _valid_octets(own.get("private_key"), 32)):
                raise PasskeySetupError("missing_or_invalid_public_key", "public_key", progress["verified_rounds"])
            progress["phase"] = "public_keys_exchanged"
        elif name == "pairing_confirm_pkt":
            if not _valid_octets(sm.peer_confirm, 16):
                raise PasskeySetupError("missing_peer_confirm", "confirm", progress["verified_rounds"])
            progress["phase"] = "confirm_received"
        elif name == "pairing_random_pkt":
            if (len(sm.peer_confirm_ok) != old_count + 1
                    or sm.passkey_round != old_round + 1):
                raise PasskeySetupError("missing_peer_random_or_round", "random", progress["verified_rounds"])
            if sm.peer_confirm_ok[-1] is not True:
                raise PasskeySetupError("peer_confirm_not_verified", "random", progress["verified_rounds"])
            progress["verified_rounds"] += 1
            mark(sul, "round_verified", progress["verified_rounds"])
            progress["phase"] = "round_verified"
        elif name == "pairing_dhkey_check_pkt":
            if progress["verified_rounds"] != 20 or not _valid_octets(sm.dhkey_check, 16):
                raise PasskeySetupError("dhkey_prerequisites_incomplete", "dhkey_check", progress["verified_rounds"])
            progress["phase"] = "dhkey_check_sent_unverified"
        elif name.startswith("ll_"):
            progress["phase"] = "link_setup"
    return outputs


def append_passkey_stage_event(path, *, candidate_index, prefix, progress, status, reason=None):
    """Record setup progress without persisting passkeys or cryptographic keys."""
    import json
    from datetime import datetime, timezone
    from pathlib import Path

    allowed = ("phase", "verified_rounds", "dhkey_check_verified", "bonding_verified")
    event = {
        "schema_version": 1,
        "utc_time": datetime.now(timezone.utc).isoformat(),
        "candidate_index": candidate_index,
        "requested_prefix": list(prefix),
        "status": status,
        "reason": reason,
        "progress": {k: (progress or {}).get(k) for k in allowed},
    }
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, sort_keys=True) + "\n")
    return event
