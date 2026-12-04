"""Decode only non-secret facts from an explicitly scoped synthetic SMP SDU.

An SMP SDU is the fully reassembled payload on the SMP channel, including Code.
This helper is deliberately not a real capture adapter: bytes alone do not prove
DUT attribution, complete reassembly or physical delivery. No keys/nonces are
copied into the result. Incomplete SDUs expose no claimed length or field values.
"""
from ..scoped_facts import validate_scoped_facts

COMMANDS = {2:'pairing_response',3:'pairing_confirm',4:'pairing_random',5:'pairing_failed',
            6:'encryption_information',7:'master_identification',8:'identity_information',
            9:'identity_address_information',10:'signing_information',11:'security_request',
            12:'public_key',13:'dhkey_check',14:'keypress'}


def synthetic_wire_facts(sdu, *, complete, dut_tx, occurrence_id, ref):
    if type(sdu) is not bytes or type(complete) is not bool or type(dut_tx) is not bool:
        raise ValueError('bytes and explicit boolean scope flags required')
    values={'scope':'wire_pdu','wire_complete':complete,'dut_tx':dut_tx}
    if sdu and sdu[0] in COMMANDS:
        values['wire_command']=COMMANDS[sdu[0]]
        if complete:
            values['wire_length']=len(sdu)
            if sdu[0]==14 and len(sdu)==2:
                values['wire_notification_type']=sdu[1]
    result={'occurrence_id':occurrence_id,'facts':{k:{'value':v,'ref':dict(ref)} for k,v in values.items()}}
    if validate_scoped_facts(result): raise ValueError('invalid scoped synthetic evidence')
    return result
