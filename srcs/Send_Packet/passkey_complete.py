"""Unmutated LE Secure Connections Passkey Entry completion for BSFuzzer-Extended.

This module finishes the Stage 3.1 pairing prefix through the BSFuzzer SUL,
not through the legacy SUL.pre_sc_passkey() function.  It does NOT modify the
Just Works path, mutation generators, or the Stage 3.1 prefix/replay rules.

A host-observed encrypted handshake and Phase 3 are *not* proof of successful
bonding.  Only a correlated ESP32 authentication event can establish that.

Bluetooth Core Vol 3 Part H (LE SC key distribution), Vol 6 Part B (encryption
start procedure).  Only the *unmutated* reference attempt is supported here;
mutations within encrypted phases belong to Stage 3.3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hmac
import secrets
import time
from typing import Optional

from BSFuzz.srcs.Send_Packet.passkey_prefix import (
    PasskeySetupError, replay_passkey_prefix,
)


# Exactly the Stage 3.1 unmutated prefix, through the DHKey Check.
# The production fuzz scheduler retains its own canonical base_path; a wiring
# test verifies these stay synchronized.  No LL encryption or Phase 3 is sent
# from the prefix replay code itself.
STAGE31_PREFIX = (
    ["ll_version_ind_pkt", "ll_feature_req_pkt", "ll_length_req_pkt",
     "smp_pairing_request_pkt", "smp_pairing_public_key_pkt"]
    + ["smp_pairing_confirm_pkt", "smp_pairing_random_pkt"] * 20
    + ["smp_pairing_dhkey_check_pkt"]
)


def generate_static_random_identity() -> str:
    """Create one compliant, 48-bit static-random LE identity address.

    The two most significant address bits are 11; the other 46 bits must
    contain at least one zero and one one. Caller caches this identity for
    the lifetime of the SUL instead of rotating it on each connection.
    """
    low = secrets.randbits(46)
    while low in (0, (1 << 46) - 1):
        low = secrets.randbits(46)
    text = f"{((3 << 46) | low):012x}"
    return ":".join(text[i:i + 2] for i in range(0, 12, 2))


class FullPairingError(RuntimeError):
    """Failure in a required UNMUTATED reference-pairing stage."""

    def __init__(self, reason: str, stage: str):
        self.reason = reason
        self.stage = stage
        super().__init__(f"{reason} at {stage}")


@dataclass(frozen=True)
class Phase3Plan:
    initiator_mask: int
    responder_mask: int
    initiator_messages: tuple[str, ...]
    responder_messages: tuple[str, ...]
    # Raw masks contain EncKey (ignored on LE SC) and potentially LinkKey.
    # The generated LTK is used in LL encryption; NEVER sent via SMP.


def plan_phase3(preq: bytes, prsp: bytes) -> Phase3Plan:
    """Validate the actual negotiation and list the expected LE SMP messages.

    Do not silently change either side's proposed masks. Reject unsupported
    cross-transport key derivation instead of claiming Phase 3 completion.
    """
    if not isinstance(preq, (bytes, bytearray)) or len(preq) != 7 or preq[0] != 0x01:
        raise FullPairingError("invalid_pairing_request", "phase1")
    if not isinstance(prsp, (bytes, bytearray)) or len(prsp) != 7 or prsp[0] != 0x02:
        raise FullPairingError("invalid_pairing_response", "phase1")
    # The unmutated reference attempt must negotiate authenticated LE SC.
    if not ((preq[3] & 0x0c) == 0x0c and (prsp[3] & 0x0c) == 0x0c):
        raise FullPairingError("sc_mitm_not_negotiated", "phase1")
    if not (7 <= min(preq[4], prsp[4]) <= 16):
        raise FullPairingError("invalid_key_size", "phase1")
    if (prsp[5] & ~preq[5]) or (prsp[6] & ~preq[6]):
        raise FullPairingError("responder_added_unrequested_key_flags", "phase3_plan")
    if (prsp[5] | prsp[6]) & 0xf0:
        raise FullPairingError("reserved_key_distribution_bits", "phase3_plan")
    if (prsp[5] | prsp[6]) & 0x08:
        raise FullPairingError("unsupported_cross_transport_linkkey", "phase3_plan")

    def messages(mask: int) -> tuple[str, ...]:
        result = []
        if mask & 0x02:  # IdKey: IRK followed by identity address
            result.extend(("SM_Identity_Information", "SM_Identity_Address_Information"))
        if mask & 0x04:  # SignKey: CSRK
            result.append("SM_Signing_Information")
        # EncKey bit MUST NOT produce SMP_Encryption_Information or
        # SMP_Master_Identification for LE Secure Connections.
        return tuple(result)

    return Phase3Plan(prsp[5], prsp[6], messages(prsp[5]), messages(prsp[6]))


def expected_responder_dhkey(sm) -> bytes:
    """Independently recompute responder Eb=f6 using original SM byte order.

    This is a verification boundary: absence of an input is a failure, never a
    fallback to zero-filled public keys or an assumed success.
    """
    from BSFuzz.libs.ble_decrypter.utils.kdf import bt_crypto_f6
    inputs = (sm.mackey, sm.mrnd, sm.srnd, sm.r, sm.prsp,
              sm.ia, sm.ia_type, sm.ra, sm.ra_type)
    if any(not isinstance(x, (bytes, bytearray)) for x in inputs):
        raise FullPairingError("missing_dhkey_material", "dhkey_check")
    lengths = (16, 16, 16, 16, 7, 6, 1, 6, 1)
    if any(len(value) != n for value, n in zip(inputs, lengths)):
        raise FullPairingError("invalid_dhkey_material_length", "dhkey_check")
    a1 = (sm.ia[::-1] + sm.ia_type)[::-1]
    a2 = (sm.ra[::-1] + sm.ra_type)[::-1]
    return bt_crypto_f6(
        sm.mackey, sm.srnd[::-1], sm.mrnd[::-1], sm.r,
        sm.prsp[1:4][::-1], a2, a1,
    )[::-1]


@dataclass
class CompletionRecord:
    status: str = "not_started"
    stage: str = "before_connection"
    rounds_verified: int = 0
    responder_dhkey_verified: bool = False
    encryption_verified: bool = False
    phase3_host_observed: bool = False
    device_authentication_verified: bool = False
    error_reason: Optional[str] = None
    received_key_messages: list[str] = field(default_factory=list)
    sent_key_messages: list[str] = field(default_factory=list)
    passkey_receive_diagnostics: list[dict] = field(default_factory=list)
    requested_key_distribution: dict = field(default_factory=dict)
    events: list[dict] = field(default_factory=list)
    started_monotonic: float = field(default_factory=time.monotonic, repr=False)

    def checkpoint(self, name: str, **extra) -> None:
        self.stage = name
        # Safe metadata only, no private keys, passkey, DHKey, session key, IRK.
        self.events.append({"stage": name, "elapsed_ms": round(
            (time.monotonic() - self.started_monotonic) * 1000, 3), **extra})

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "stage": self.stage,
            "rounds_verified": self.rounds_verified,
            "responder_dhkey_verified": self.responder_dhkey_verified,
            "encryption_verified": self.encryption_verified,
            "phase3_host_observed": self.phase3_host_observed,
            "device_authentication_verified": self.device_authentication_verified,
            "error_reason": self.error_reason,
            "received_key_messages": self.received_key_messages,
            "sent_key_messages": self.sent_key_messages,
            "passkey_receive_diagnostics": self.passkey_receive_diagnostics,
            "requested_key_distribution": self.requested_key_distribution,
            "events": self.events,
        }


class FullPasskeySession:
    """State-checked, unmutated reference pairing using BSFuzzer's actual SUL.

    Only the SUL is responsible for BLE packet generation, SM f4/f5/f6, and
    link-layer crypto.  We verify postconditions before advancing stages and
    never reinterpret a failed attempt as a Bluetooth compliance verdict.
    """

    def __init__(self, sul, *, stage_timeout: float = 8.0,
                 responder_timeout: float = 12.0, settle_seconds: float = 8.0):
        self.sul = sul
        self.stage_timeout = float(stage_timeout)
        self.responder_timeout = float(responder_timeout)
        self.settle_seconds = float(settle_seconds)
        if (self.stage_timeout <= 0 or self.responder_timeout <= 0
                or self.settle_seconds < 0):
            raise ValueError("stage/responder timeout must be positive; settle must be nonnegative")
        self.record = CompletionRecord()
        self.raw_rx = []
        self.decoded_rx = []

    def _latest(self, layer: str, *, decoded: bool = True):
        for pkt in reversed(self.decoded_rx if decoded else self.raw_rx):
            if pkt is not None and hasattr(pkt, "haslayer") and pkt.haslayer(layer):
                return pkt.getlayer(layer)
        return None

    def _received_failed(self) -> bool:
        return self._latest("SM_Failed") is not None or self._latest("SM_Failed", decoded=False) is not None

    def _pump(self):
        # Receive a single packet; the dongle owns retransmission/air timing.
        from scapy.layers.bluetooth4LE import BTLE
        data = self.sul.driver.raw_receive()
        if not data:
            return
        packet = BTLE(data)
        self.raw_rx.append(packet)
        processed = self.sul.packet_construction.receive_packet_handler(packet)
        # The installed handler wrapper already captures successfully decoded
        # messages.  Do not record a raw encrypted packet as verified.
        if processed is None and self.sul.packet_construction.encrypted:
            # No valid decrypted packet/MIC: do not pretend it was decoded.
            pass

    def _until(self, layer: str, timeout: float, *, decoded: bool = True):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self._received_failed():
                raise FullPairingError("peer_pairing_failed", self.record.stage)
            found = self._latest(layer, decoded=decoded)
            if found is not None:
                return found
            self._pump()
        if self._received_failed():
            raise FullPairingError("peer_pairing_failed", self.record.stage)
        raise FullPairingError("missing_" + layer.lower(), self.record.stage)

    def _capture_receive(self, *args, **kwargs):
        packets = self._original_receive(*args, **kwargs)
        if isinstance(packets, list):
            self.raw_rx.extend(packets)
        return packets

    def _capture_processed(self, packet):
        decoded = self._original_process(packet)
        if decoded is not None and hasattr(decoded, "haslayer"):
            self.decoded_rx.append(decoded)
        return decoded

    def _require_encryption_keys(self):
        pc = self.sul.packet_construction
        if not isinstance(pc.sm.ltk, bytes) or len(pc.sm.ltk) != 16 or pc.sm.ltk == bytes(16):
            raise FullPairingError("derived_ltk_missing", "encryption")
        ll_ltk = pc.ll_enc.get_ltk()
        if not isinstance(ll_ltk, bytes) or len(ll_ltk) != 16 or ll_ltk == bytes(16):
            raise FullPairingError("ll_ltk_missing", "encryption")
        if not hmac.compare_digest(pc.sm.ltk, ll_ltk):
            raise FullPairingError("ll_and_sm_ltk_disagree", "encryption")

    def _complete_encryption(self):
        from scapy.layers.bluetooth4LE import LL_ENC_REQ
        pc = self.sul.packet_construction
        self.record.checkpoint("encryption_request")
        self._require_encryption_keys()
        enc_req = self.sul.get_packet("ll_enc_req_pkt")
        if enc_req is None or not enc_req.haslayer(LL_ENC_REQ):
            raise FullPairingError("could_not_construct_ll_enc_req", "encryption")
        # LE SC initial encryption: derived LTK, RAND=0, EDIV=0.
        enc_req[LL_ENC_REQ].rand = 0
        enc_req[LL_ENC_REQ].ediv = 0
        self.sul.packet_send_received_control(send_pkt=enc_req)
        self._until("LL_ENC_RSP", self.stage_timeout)
        self.record.checkpoint("encryption_response")
        # Under the inherited controller, receive_ll_handle calculates SK/IV.
        session_key = pc.ll_enc.get_sk()
        if not isinstance(session_key, bytes) or len(session_key) != 16 or session_key == bytes(16):
            raise FullPairingError("session_key_not_derived", "encryption")
        self._until("LL_START_ENC_REQ", self.stage_timeout)
        self.record.checkpoint("encryption_start_request")
        if not pc.encrypted or not pc.ll_enc.ll_encryption:
            raise FullPairingError("encryption_state_not_armed", "encryption")
        start_rsp = self.sul.get_packet("ll_start_enc_rsp_pkt")
        if start_rsp is None:
            raise FullPairingError("could_not_construct_ll_start_enc_rsp", "encryption")
        # SUL.packet_send_received_control encrypts exactly once. Do not feed
        # it an already-encrypted packet (the v4 diagnostic's double-CCM risk).
        self.sul.packet_send_received_control(send_pkt=start_rsp)
        self._until("LL_START_ENC_RSP", self.stage_timeout)
        self.record.encryption_verified = True
        self.record.checkpoint("encryption_verified")

    def _reject_unexpected_distribution(self, expected: tuple[str, ...]):
        """Do not silently accept extra/legacy SMP keys under LE Secure Connections."""
        all_messages = (
            "SM_Identity_Information", "SM_Identity_Address_Information",
            "SM_Signing_Information", "SM_Encryption_Information",
            "SM_Master_Identification",
        )
        for pkt in self.decoded_rx:
            if pkt is None or not hasattr(pkt, "haslayer"):
                continue
            for name in all_messages:
                if pkt.haslayer(name) and name not in expected:
                    raise FullPairingError("unnegotiated_or_legacy_phase3_key:" + name, "phase3")

    def _observe_responder_distribution(self, expected: tuple[str, ...]):
        """Expect peer messages *in order*; ignore retransmissions of same packet.

        The encrypted SMP packets must have been decoded via the controller's
        receive handler.  Raw radio packets never count as decrypted evidence.
        """
        observed = []
        end = time.monotonic() + self.responder_timeout
        while time.monotonic() < end:
            if self._received_failed():
                raise FullPairingError("peer_pairing_failed", "phase3")
            self._reject_unexpected_distribution(expected)
            names = []
            for pkt in self.decoded_rx:
                if pkt is None or not hasattr(pkt, "haslayer"):
                    continue
                for name in expected:
                    if pkt.haslayer(name):
                        if name not in names:  # reobserved link-layer retransmission
                            names.append(name)
            if names == list(expected):
                self.record.received_key_messages = names
                return
            if names != list(expected[:len(names)]):
                raise FullPairingError("responder_key_messages_out_of_order", "phase3")
            observed = names
            self._pump()
        raise FullPairingError("responder_keys_missing:" + ",".join(
            name for name in expected if name not in observed), "phase3")

    def _send_initiator_distribution(self, names: tuple[str, ...]):
        from scapy.layers.bluetooth4LE import BTLE, BTLE_DATA
        from scapy.layers.bluetooth import (
            L2CAP_Hdr, SM_Hdr, SM_Identity_Information,
            SM_Identity_Address_Information, SM_Signing_Information,
        )
        pc = self.sul.packet_construction
        if not self.record.encryption_verified or not pc.encrypted:
            raise FullPairingError("plaintext_phase3_forbidden", "phase3")
        # These are identity and signing keys generated by this SUL, NOT the
        # derived LE-SC LTK. No legacy Encryption Information / Master ID.
        for name in names:
            if name == "SM_Identity_Information":
                irk = pc.ll_enc.get_irk()
                if not isinstance(irk, bytes) or len(irk) != 16:
                    raise FullPairingError("initiator_irk_invalid", "phase3")
                payload = SM_Identity_Information(irk=irk)
            elif name == "SM_Identity_Address_Information":
                # Distribute the CENTRAL's static-random address, not ESP32 RPA.
                payload = SM_Identity_Address_Information(atype=1, address=self.sul.master_address)
            elif name == "SM_Signing_Information":
                csrk = pc.ll_enc.get_csrk()
                if not isinstance(csrk, bytes) or len(csrk) != 16:
                    raise FullPairingError("initiator_csrk_invalid", "phase3")
                payload = SM_Signing_Information(csrk=csrk)
            else:
                raise FullPairingError("unknown_distribution_message", "phase3")
            clear = (BTLE(access_addr=pc.access_address) / BTLE_DATA() /
                     L2CAP_Hdr() / SM_Hdr() / payload)
            encrypted = pc.encryption_check(clear)  # exactly one CCM encryption
            self.sul.driver.send(encrypted, print_tx=False)
            self.record.sent_key_messages.append(name)
            self._pump()  # give peer room to acknowledge/respond

    def run(self) -> CompletionRecord:
        if not getattr(self.sul, "passkey_entry", False):
            raise FullPairingError("passkey_entry_not_enabled", "before_connection")
        if int(getattr(self.sul, "iat", -1)) != 1:
            raise FullPairingError("static_random_initiator_required", "before_connection")
        if "ll_pkts" not in self.sul.return_handle_layer or "smp_pkts" not in self.sul.return_handle_layer:
            raise FullPairingError("rx_ll_and_smp_handlers_required", "before_connection")

        self.record.status = "running"
        self._original_receive = self.sul.packet_send_received
        self.sul.packet_send_received = self._capture_receive
        original_strict = getattr(self.sul, "passkey_strict_receive", False)
        original_timeout = getattr(self.sul, "passkey_response_timeout_seconds", None)
        self.sul.passkey_strict_receive = True
        self.sul.passkey_response_timeout_seconds = self.stage_timeout
        try:
            self.record.checkpoint("phase2_prefix")
            # The full unmutated reference pairing waits for EACH expected SMP
            # response; the inherited generic receiver may finish on unrelated
            # LL packets. Stage 3.1 fuzz scheduling is left unchanged.
            replay_passkey_prefix(self.sul, STAGE31_PREFIX, STAGE31_PREFIX)
            self.raw_rx.extend(getattr(self.sul, "passkey_reference_rx_packets", []))
            sm = self.sul.packet_construction.sm
            self.record.rounds_verified = int(self.sul.passkey_progress["verified_rounds"])
            if self.record.rounds_verified != 20 or len(sm.peer_confirm_ok) != 20 or not all(
                    x is True for x in sm.peer_confirm_ok):
                raise FullPairingError("twenty_rounds_not_verified", "phase2_prefix")
            self.record.checkpoint("20_confirm_rounds_verified")
            plan = plan_phase3(sm.preq, sm.prsp)
            self.record.requested_key_distribution = {
                "initiator_mask": plan.initiator_mask,
                "responder_mask": plan.responder_mask,
                "enc_key_ignored_for_le_sc": True,
            }
            self._require_encryption_keys()
            # Attach capture to the CURRENT packet constructor; SUL.pre()
            # replaces it on each connection.
            pc = self.sul.packet_construction
            self._original_process = pc.receive_packet_handler
            pc.receive_packet_handler = self._capture_processed
            try:
                self.record.checkpoint("dhkey_check")
                peer_check = self._latest("SM_DHKey_Check", decoded=False)
                if peer_check is None:
                    peer_check = self._until("SM_DHKey_Check", self.stage_timeout,
                                             decoded=False)
                wire_check = bytes(peer_check.getfieldval("dhkey_check"))
                if len(wire_check) != 16 or not hmac.compare_digest(
                        expected_responder_dhkey(sm), wire_check):
                    raise FullPairingError("responder_dhkey_check_mismatch", "dhkey_check")
                self.record.responder_dhkey_verified = True
                self.record.checkpoint("responder_dhkey_verified")
                self._complete_encryption()
                self.record.checkpoint("phase3_distribution")
                if plan.responder_messages:
                    self._observe_responder_distribution(plan.responder_messages)
                self._reject_unexpected_distribution(plan.responder_messages)
                self._send_initiator_distribution(plan.initiator_messages)
                # Give the responder time to finish internal authentication and
                # bonding. This does not observe ESP-IDF AUTH_CMPL itself.
                end = time.monotonic() + self.settle_seconds
                while time.monotonic() < end:
                    if self._received_failed():
                        raise FullPairingError("peer_pairing_failed_after_distribution", "phase3")
                    self._pump()
                if self._received_failed():
                    raise FullPairingError("peer_pairing_failed_after_distribution", "phase3")
                self._reject_unexpected_distribution(plan.responder_messages)
                self.record.phase3_host_observed = True
                self.record.status = "host_complete_device_unverified"
                self.record.checkpoint("host_exchange_completed")
            finally:
                pc.receive_packet_handler = self._original_process
        except (FullPairingError, PasskeySetupError) as exc:
            self.record.rounds_verified = int(getattr(self.sul, "passkey_progress", {}).get(
                "verified_rounds", self.record.rounds_verified))
            self.record.status = "failed"
            self.record.error_reason = getattr(exc, "reason", type(exc).__name__)
            self.record.checkpoint("failed", reason=self.record.error_reason)
        except KeyboardInterrupt:
            self.record.status = "interrupted"
            self.record.error_reason = "keyboard_interrupt"
            self.record.checkpoint("interrupted")
            raise
        except Exception as exc:
            self.record.status = "error"
            self.record.error_reason = type(exc).__name__
            self.record.checkpoint("error", reason=self.record.error_reason)
            # The runner must persist this failed attempt rather than lose
            # evidence through an uncaught exception. No further BLE sends.
        finally:
            self.sul.packet_send_received = self._original_receive
            self.sul.passkey_strict_receive = original_strict
            if original_timeout is None:
                if hasattr(self.sul, "passkey_response_timeout_seconds"):
                    delattr(self.sul, "passkey_response_timeout_seconds")
            else:
                self.sul.passkey_response_timeout_seconds = original_timeout
            self.record.passkey_receive_diagnostics = list(getattr(
                self.sul, "passkey_reference_rx_stats", []))
        return self.record
