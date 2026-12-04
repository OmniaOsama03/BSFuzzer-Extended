"""Extra, opt-in host observations for feature exchange and terminal ordering.

No expected protocol fields or planned tokens become observations. Request
bytes are the exact serialized packet supplied to the existing driver; they
are NOT proof of delivery. Post-failure collection is a separate, bounded
receive-only window, never a reason to transmit or modify the original stop.
"""
import hashlib
import os
import time

from .campaign_wire import _header, parse_record, record_rx

REQUEST_FLAG = 'BSFUZZ_ORACLE_RX_CAPTURE'
POST_FAILURE_FLAG = 'BSFUZZ_ORACLE_POST_FAILURE_CAPTURE'
POST_FAILURE_SECONDS = 0.25


def request_record(raw, driver, pc):
    if (type(driver).__name__ != 'NRF52Dongle' or
            not type(driver).__module__.endswith('libs.driver.NRF52_dongle') or
            pc.encrypted is not False or pc.ll_enc.ll_encryption is not False):
        return None
    raw = bytes(raw)
    length = _header(raw[:10], len(raw), pc.access_address)
    if length != 7 or raw[10] != 1:
        return None
    return {'source': 'host_serialized_pairing_request_v1', 'frame_hex': raw.hex(),
            'frame_sha256': hashlib.sha256(raw).hexdigest(),
            'active_access_address': pc.access_address}


def capture_request(packet, sul):
    """Observe serialization only. A capture error never blocks the send."""
    if os.environ.get(REQUEST_FLAG) != '1':
        return None
    try:
        from scapy.compat import raw
        value = request_record(raw(packet), sul.driver, sul.packet_construction)
        return {'record': value, 'error': None if value else 'unsupported_request_capture'}
    except Exception:
        return {'record': None, 'error': 'request_capture_failed'}


def parse_request(envelope, expected_sha):
    if not isinstance(envelope, dict) or set(envelope) != {'record', 'error'}:
        raise ValueError('invalid request capture envelope')
    record = envelope['record']
    if record is None:
        if envelope['error'] not in ('unsupported_request_capture', 'request_capture_failed'):
            raise ValueError('invalid request capture error')
        return None
    if (envelope['error'] is not None or not isinstance(record, dict) or
            set(record) != {'source', 'frame_hex', 'frame_sha256', 'active_access_address'} or
            record['source'] != 'host_serialized_pairing_request_v1' or
            not isinstance(record['frame_hex'], str) or len(record['frame_hex']) != 40):
        raise ValueError('invalid request capture record')
    raw = bytes.fromhex(record['frame_hex'])
    if (hashlib.sha256(raw).hexdigest() != record['frame_sha256'] or
            record['frame_sha256'] != expected_sha or
            _header(raw[:10], len(raw), record['active_access_address']) != 7 or raw[10] != 1):
        raise ValueError('request capture differs from sent serialization')
    return dict(zip(('iocap', 'oob', 'authentication', 'max_key_size',
                     'initiator_key_distribution', 'responder_key_distribution'), raw[11:17]))


def capture_post_failure(sul, decode, *, clock=time.monotonic, clock_ns=time.monotonic_ns):
    """First active-link frame only, with no handler, no resend and no verdict.

    The original observer has already stopped. The optional new window adds
    up to 0.25s plus any blocking driver-read overhead. Do not compare timing
    or outcomes with runs where this separate capture policy was disabled.
    """
    result = {'policy': 'first_active_frame_after_failure_v1',
              'max_seconds': POST_FAILURE_SECONDS, 'raw_frames': 0,
              'active_frames': 0, 'capture_errors': 0, 'record': None}
    start_ns = clock_ns()
    deadline = clock() + POST_FAILURE_SECONDS
    try:
        while clock() < deadline:
            data = sul.driver.raw_receive()
            if not data:
                continue
            result['raw_frames'] += 1
            packet = decode(data)
            if getattr(packet, 'access_addr', None) != sul.packet_construction.access_address:
                continue
            result['active_frames'] += 1
            result['record'] = record_rx(data, packet, sul.driver, sul.packet_construction,
                                         0, clock_ns() - start_ns)
            break
    except Exception:
        result['capture_errors'] += 1
    return result


def parse_post_failure(envelope):
    if (not isinstance(envelope, dict) or set(envelope) != {'policy', 'max_seconds',
            'raw_frames', 'active_frames', 'capture_errors', 'record'} or
            envelope['policy'] != 'first_active_frame_after_failure_v1' or
            envelope['max_seconds'] != POST_FAILURE_SECONDS or
            any(type(envelope[k]) is not int or envelope[k] < 0 for k in
                ('raw_frames', 'active_frames', 'capture_errors')) or
            envelope['active_frames'] > min(1, envelope['raw_frames']) or
            envelope['capture_errors'] > 1):
        raise ValueError('invalid post-failure capture')
    record = envelope['record']
    if record is None:
        return None
    if envelope['active_frames'] != 1 or envelope['capture_errors'] != 0:
        raise ValueError('contradictory post-failure capture')
    parsed = parse_record(record)
    if record['frame_index'] != 0 or record['legacy_event_position'] is not None:
        raise ValueError('invalid post-failure frame position')
    return parsed


def observed_continuation(failure, after):
    """Positive evidence only: same link, distinct new SN and continuation PDU.

    A retransmission of Pairing Failed, an empty frame, no frame or a new
    Security Request is NOT evidence of continuation. No claim about complete
    history, DUT internals or independent RF direction is made.
    """
    first, second = parse_record(failure), parse_record(after)
    if (first['command'] != 'pairing_failed' or not first['full_frame_hash_rechecked'] or
            second['command'] not in ('pairing_confirm', 'pairing_random', 'dhkey_check') or
            second['length'] != 17 or failure['active_access_address'] != after['active_access_address']):
        return False
    sn1 = (bytes.fromhex(failure['header_hex'])[4] >> 3) & 1
    sn2 = (bytes.fromhex(after['header_hex'])[4] >> 3) & 1
    return sn1 != sn2
