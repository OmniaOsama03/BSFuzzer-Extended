"""Opt-in Stage 3.3.7: mutated initiator IRK then ONE reference Identity Address.

Only for the previously verified ESP32 negotiation of initiator IdKey distribution
(SM_Identity_Information followed by SM_Identity_Address_Information).
There is no recovery, alteration of IRK, generated cryptographic value, retries,
or speculative continuation beyond that one required identity-address message.
Neither host evidence nor an ESP32 timeout proves IRK acceptance or violation.
"""
from __future__ import annotations

import hashlib

from BSFuzz.srcs.Send_Packet.passkey_phase3_probe import (
    Phase3IRKMutationSession, _IntentionalStopAfterInjection,
)
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import MutationProbeError


class Phase3IRKAddressFollowupSession(Phase3IRKMutationSession):
    """Alternate to inject-and-stop, explicitly sends one unmutated Id Address."""

    def __init__(self, sul, *, mutation_bytes, **kwargs):
        super().__init__(sul, mutation_bytes=mutation_bytes, **kwargs)
        self.followup = {
            'policy': 'one_original_encrypted_identity_address_after_mutated_irk',
            'expected_initiator_distribution': [
                'SM_Identity_Information', 'SM_Identity_Address_Information'],
            'transmission': 'not_attempted', 'driver_send_returned': False,
            'encrypted_once': False, 'further_distribution_sent': False,
        }

    def _send_initiator_distribution(self, names):
        if tuple(names) != ('SM_Identity_Information', 'SM_Identity_Address_Information'):
            raise MutationProbeError('phase3_followup_requires_exact_negotiated_idkey_pair', 'phase3')
        # The parent sends one IRK mutant and raises a sentinel after driver.send.
        # Do NOT swallow any other exception (including encryption/send failures).
        try:
            super()._send_initiator_distribution(names)
        except _IntentionalStopAfterInjection:
            if not (self.injection['driver_send_returned'] and
                    self.record.encryption_verified):
                raise MutationProbeError('mutated_irk_not_verified_before_followup', 'phase3')
            if self._received_failed():
                raise MutationProbeError('peer_failed_before_identity_address', 'phase3')
            from scapy.compat import raw
            from scapy.layers.bluetooth4LE import BTLE, BTLE_DATA
            from scapy.layers.bluetooth import L2CAP_Hdr, SM_Hdr, SM_Identity_Address_Information
            pc = self.sul.packet_construction
            if not pc.encrypted or not pc.ll_enc.ll_encryption:
                raise MutationProbeError('encryption_lost_before_identity_address', 'phase3')
            if int(self.sul.iat) != 1:
                raise MutationProbeError('expected_static_random_identity', 'phase3')
            # Same unmodified payload constructed by FullPasskeySession.
            clear = (BTLE(access_addr=pc.access_address) / BTLE_DATA() /
                     L2CAP_Hdr() / SM_Hdr() /
                     SM_Identity_Address_Information(atype=1, address=self.sul.master_address))
            smp = raw(clear.getlayer('SM_Hdr'))
            if len(smp) != 8 or smp[0] != 0x09 or smp[1] != 1:
                raise MutationProbeError('unexpected_original_identity_address_layout', 'phase3')
            self.followup['reference_smp_sha256'] = hashlib.sha256(smp).hexdigest()
            encrypted = pc.encryption_check(clear)  # exactly one normal CCM operation
            if encrypted is None or not encrypted.haslayer('BTLE_DATA') or encrypted.haslayer('SM_Hdr'):
                raise MutationProbeError('address_followup_not_encrypted', 'phase3')
            self.followup['encrypted_once'] = True
            self.followup['encrypted_frame_sha256'] = hashlib.sha256(raw(encrypted)).hexdigest()
            self.followup['transmission'] = 'attempted'
            self.sul.driver.send(encrypted, print_tx=False)
            self.followup['driver_send_returned'] = True
            # Parent's intentional sentinel is allowed ONLY after this send.
            # No later messages or optimistic reference completion.
            raise _IntentionalStopAfterInjection()

    def run_probe(self):
        trace = super().run_probe()
        trace['phase3_identity_address_followup_evidence'] = dict(self.followup)
        successful = (trace.get('status') == 'phase3_mutation_sent_host_only'
                      and self.followup['driver_send_returned']
                      and self.followup['encrypted_once'])
        if successful:
            trace['status'] = 'phase3_mutation_and_address_sent_host_only'
            trace['continuation'] = 'one_unmutated_encrypted_identity_address_after_mutated_irk'
        else:
            trace['status'] = 'not_completed'
            trace['continuation'] = 'phase3_address_followup_not_completed'
        trace['reference_phase3_host_complete'] = False
        trace['device_authentication_verified'] = False
        return trace
