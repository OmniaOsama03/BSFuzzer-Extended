"""Capture and re-read narrowly scoped host RX evidence; stdlib only.

No reassembly, decryption, deduplication, DUT state inference, or verdicts.
The NRF52 driver returns DATA (not DATA_TX) after serial checksum validation.
That is host-side attribution, NOT independent RF source authentication.
Only nonsecret SMP payloads (Response, Failed, Keypress) are retained.
Other SMP payloads are redacted; their length remains a recorded observation.
"""
import hashlib
import re

from .smp_wire import COMMANDS

SOURCE = 'nrf52_data_host_rx_active_link_v1'
SAFE_LENGTHS = {2: 7, 5: 2, 14: 2}


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _header(header, size, access_address):
    if (len(header) != 10 or type(size) is not int or type(access_address) is not int
            or not 0 <= access_address <= 0xffffffff):
        raise ValueError('invalid frame header/size/address')
    if int.from_bytes(header[:4], 'little') != access_address:
        raise ValueError('different access address')
    # BTLE AA (4), data header (2), L2CAP header (4), SMP SDU, CRC (3).
    if header[4] & 3 != 2 or header[5] != size - 9:
        raise ValueError('not a complete LL start frame')
    length = int.from_bytes(header[6:8], 'little')
    if header[8:10] != b'\x06\x00' or length < 1 or length != size - 13:
        raise ValueError('not a complete single-frame SMP SDU')
    return length


def record_rx(data, packet, driver, pc, frame_index, elapsed_ns, legacy_event_position=None):
    """Return evidence only for the existing real driver and plaintext decode.

    This function must not change packet/state objects or influence the receive
    decision. An unsupported/truncated frame returns None. Host flags describe
    the host's expected plaintext phase, not a proof of peer encryption state.
    """
    if (type(driver).__name__ != 'NRF52Dongle' or
            not type(driver).__module__.endswith('libs.driver.NRF52_dongle') or
            pc.encrypted is not False or pc.ll_enc.ll_encryption is not False or
            not packet.haslayer('SM_Hdr')):
        return None
    raw = bytes(data)
    try:
        length = _header(raw[:10], len(raw), pc.access_address)
    except ValueError:
        return None
    code = raw[10]
    if code not in COMMANDS or packet.getlayer('SM_Hdr').getfieldval('sm_command') != code:
        return None
    # Keep the header and code only for cryptographic/identity payloads.
    # Never log keys, nonces, commitments or peer identity addresses here.
    return {'source': SOURCE, 'frame_index': frame_index,
            'elapsed_ns': elapsed_ns, 'legacy_event_position': legacy_event_position,
            'active_access_address': pc.access_address,
            'frame_size': len(raw), 'frame_sha256': _digest(raw),
            'header_hex': raw[:10].hex(), 'code': code,
            'safe_sdu_hex': raw[10:10 + length].hex() if SAFE_LENGTHS.get(code) == length else None,
            'safe_crc_hex': raw[-3:].hex() if SAFE_LENGTHS.get(code) == length else None,
            'host_plaintext_phase': True}


def parse_record(record):
    """Recheck structural evidence, returning only independently parsed fields.

    A redacted payload's hash is provenance, not a rechecked full frame hash.
    Complete here means a single host-received, length-consistent frame/SDU;
    it does not imply a complete observation window or a unique SMP message.
    """
    keys = {'source', 'frame_index', 'elapsed_ns', 'legacy_event_position', 'active_access_address',
            'frame_size', 'frame_sha256', 'header_hex', 'code', 'safe_sdu_hex', 'safe_crc_hex',
            'host_plaintext_phase'}
    if (not isinstance(record, dict) or set(record) != keys or record['source'] != SOURCE
            or record['host_plaintext_phase'] is not True or
            not all(type(record[k]) is int and record[k] >= 0 for k in ('frame_index', 'elapsed_ns'))
            or not isinstance(record['frame_sha256'], str)
            or not re.fullmatch(r'[0-9a-f]{64}', record['frame_sha256'])
            or not isinstance(record['header_hex'], str)
            or not re.fullmatch(r'[0-9a-f]{20}', record['header_hex'])):
        raise ValueError('invalid campaign RX evidence record')
    legacy = record['legacy_event_position']
    if legacy is not None and (type(legacy) is not int or legacy < 0):
        raise ValueError('invalid legacy event index')
    length = _header(bytes.fromhex(record['header_hex']), record['frame_size'], record['active_access_address'])
    code = record['code']
    if type(code) is not int or code not in COMMANDS:
        raise ValueError('unknown SMP code')
    safe = record['safe_sdu_hex']
    fields = {}
    if SAFE_LENGTHS.get(code) == length:
        if (not isinstance(safe, str) or len(safe) != length * 2
                or not re.fullmatch(r'[0-9a-f]+', safe)):
            raise ValueError('invalid retained SMP SDU')
        sdu = bytes.fromhex(safe)
        crc = record['safe_crc_hex']
        if not isinstance(crc, str) or not re.fullmatch(r'[0-9a-f]{6}', crc):
            raise ValueError('invalid retained CRC bytes')
        if _digest(bytes.fromhex(record['header_hex']) + sdu + bytes.fromhex(crc)) != record['frame_sha256']:
            raise ValueError('retained frame hash mismatch')
        if sdu[0] != code:
            raise ValueError('SMP code conflicts with retained SDU')
        if code == 2 and length == 7:
            fields = dict(zip(('iocap', 'oob', 'authentication', 'max_key_size',
                               'initiator_key_distribution', 'responder_key_distribution'), sdu[1:]))
        elif code == 5 and length == 2:
            fields = {'reason': sdu[1]}
        elif code == 14 and length == 2:
            fields = {'notification_type': sdu[1]}
    elif safe is not None or record['safe_crc_hex'] is not None:
        raise ValueError('unexpected non-redacted SMP payload')
    return {'command': COMMANDS[code], 'length': length, 'fields': fields,
            'full_frame_hash_rechecked': safe is not None}
