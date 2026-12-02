"""Stage 3.3.4: explicit single encrypted IRK-payload mutation development probe.

The subclass inherits the *entire* verified Stage 3.2 reference through
Phase 2, responder f6, link encryption, and responder key distribution. It
intercepts only the first initiator distribution message, and intentionally
halts the unmutated reference run after ONE altered encrypted payload.

Do not interpret FullPasskeySession's deliberate internal halt as a normal
successful pairing; the outer result explicitly calls it an injected mutation.
No unmutated Phase 3 suffix, key restoration, or implied bonding success.
"""
from __future__ import annotations

import hashlib

from BSFuzz.srcs.Send_Packet.passkey_complete import FullPasskeySession
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import MutationProbeError
from BSFuzz.srcs.Test_Seq_Generation.mutation_execution import validate_field_mutation


PHASE3_TARGET = ('identity_information_pkt', 'SM_Identity_Information', 'irk')


class _IntentionalStopAfterInjection(Exception):
    """Only raised AFTER a successful driver.send; blocks reference suffix."""


def validate_irk_seed(seed, xml_width):
    if not (isinstance(seed, list) and len(seed) == 4 and seed[:3] == list(PHASE3_TARGET)):
        raise MutationProbeError('phase3_seed_field_not_approved', 'preflight')
    result = validate_field_mutation(seed, xml_width)
    if not result.ready:
        raise MutationProbeError(result.reason, 'xml_preflight')
    if result.bit_length != 128 or len(result.value_bytes) != 16:
        raise MutationProbeError('phase3_irk_requires_128_bits_and_16_octets', 'preflight')
    return result.value_bytes


class Phase3IRKMutationSession(FullPasskeySession):
    """One payload mutation *after* authenticated encryption verified on host."""

    def __init__(self, sul, *, mutation_bytes, **kwargs):
        if not isinstance(mutation_bytes, bytes) or len(mutation_bytes) != 16:
            raise ValueError('IRK mutation must contain exactly 16 octets')
        super().__init__(sul, **kwargs)
        self.mutation_bytes = mutation_bytes
        self.injection = {
            'mutation_transmission': 'not_attempted',
            'driver_send_returned': False,
            'payload_verified': False,
            'encrypted_frame_constructed': False,
            'reference_terminated_intentionally': False,
            'air_delivery': 'not_proven',
            'spec_validation': 'not_evaluated',
            'fault_classification': 'not_assessed',
        }

    def _send_initiator_distribution(self, names: tuple[str, ...]):
        from scapy.compat import raw
        from scapy.layers.bluetooth4LE import BTLE, BTLE_DATA
        from scapy.layers.bluetooth import L2CAP_Hdr, SM_Hdr, SM_Identity_Information

        pc = self.sul.packet_construction
        if (not self.record.responder_dhkey_verified or
                not self.record.encryption_verified or
                not pc.encrypted or not pc.ll_enc.ll_encryption):
            raise MutationProbeError('encryption_prerequisites_not_verified', 'phase3')
        if not names or names[0] != 'SM_Identity_Information':
            # Do not fabricate distribution outside actual negotiated masks.
            raise MutationProbeError('initiator_irk_distribution_not_negotiated_first', 'phase3')
        source_irk = pc.ll_enc.get_irk()
        if not isinstance(source_irk, bytes) or len(source_irk) != 16:
            raise MutationProbeError('reference_irk_not_16_bytes', 'phase3')
        if self.mutation_bytes == source_irk:
            raise MutationProbeError('mutation_equals_reference_irk', 'phase3')
        clear = (BTLE(access_addr=pc.access_address) / BTLE_DATA() /
                 L2CAP_Hdr() / SM_Hdr() / SM_Identity_Information(irk=source_irk))
        pre = raw(clear.getlayer('SM_Hdr'))
        if len(pre) != 17 or pre[1:] != source_irk:
            raise MutationProbeError('unexpected_reference_irk_pdu', 'phase3')
        clear.getlayer('SM_Identity_Information').setfieldval('irk', self.mutation_bytes)
        post = raw(clear.getlayer('SM_Hdr'))
        if post != pre[:1] + self.mutation_bytes:
            raise MutationProbeError('mutation_modified_other_smp_payload', 'phase3')
        self.injection.update({
            'payload_verified': True,
            'smp_command_hex': pre[:1].hex(),
            'original_irk_sha256': hashlib.sha256(source_irk).hexdigest(),
            'mutated_irk_sha256': hashlib.sha256(self.mutation_bytes).hexdigest(),
            'cryptography_policy': 'normal_LE_CCM_for_mutated_cleartext_payload_exactly_once',
        })
        # Encryption is transport encoding, not cryptographic repair of the IRK.
        # Never call get_packet() or encryption_check() a second time.
        encrypted = pc.encryption_check(clear)
        if encrypted is None or not encrypted.haslayer('BTLE_DATA') or encrypted.haslayer('SM_Hdr'):
            raise MutationProbeError('encrypted_frame_not_opaque_to_smp', 'phase3')
        self.injection['encrypted_frame_constructed'] = True
        self.injection['encrypted_frame_sha256'] = hashlib.sha256(raw(encrypted)).hexdigest()
        self.injection['mutation_transmission'] = 'attempted'
        self.sul.driver.send(encrypted, print_tx=False)
        self.injection['driver_send_returned'] = True
        self.injection['reference_terminated_intentionally'] = True
        # We must NOT allow FullPasskeySession.run to send the following
        # Identity Address or to claim Phase 3 host completion after mutation.
        raise _IntentionalStopAfterInjection()

    def run_probe(self):
        """Return segregated reference checkpoints and mutation observation.

        FullPasskeySession.run catches the intentional sentinel as a generic
        error; we explicitly translate ONLY this exact sentinel and ONLY when
        the driver send returned. All other exceptions remain failures.
        """
        record = self.run()
        expected = '_IntentionalStopAfterInjection'
        injected = (record.status == 'error' and record.error_reason == expected
                    and self.injection['driver_send_returned']
                    and self.injection['reference_terminated_intentionally'])
        trace = {
            'status': 'phase3_mutation_sent_host_only' if injected else 'not_completed',
            'stage': 'post_mutated_phase3_irksend' if injected else record.stage,
            'prefix_verified_rounds': record.rounds_verified,
            'responder_dhkey_verified': record.responder_dhkey_verified,
            'encryption_verified': record.encryption_verified,
            'responder_phase3_messages': record.received_key_messages,
            'reference_phase3_host_complete': False,
            'device_authentication_verified': False,
            'mutation_transmission': self.injection['mutation_transmission'],
            'driver_send_returned': self.injection['driver_send_returned'],
            'mutation_evidence': dict(self.injection),
            'continuation': 'intentionally_stopped_before_remaining_initiator_keys',
            'error_reason': None if injected else record.error_reason,
            'stage32_reference_internal_status': record.status,
            'stage32_reference_internal_reason': record.error_reason,
            'reference_events': record.events,
            'receive_diagnostics': record.passkey_receive_diagnostics,
            'device_observation': 'external_esp32_log_required',
            'spec_validation': 'not_evaluated',
            'fault_classification': 'not_assessed',
            'air_delivery': 'not_proven',
        }
        return trace
