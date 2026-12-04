"""Opt-in host/dongle observations for *positive*, scoped SMP ordering.

Never asserts a complete air history or treats a host serialization as receipt.
The TX echo is a dongle report, not independent RF. Its sequence number plus
an observed NESN transition provides link-layer acknowledgement evidence only.
No keys, passkeys, nonces, commitments or identity addresses are retained.
Non-retained payload hashes cannot be rechecked offline. Source integrity is
provided by the enclosing probe artifact hash; it is not capture authentication.
"""
import hashlib
import os
import re

FLAG = 'BSFUZZ_ORACLE_TIMELINE_CAPTURE'
MAX_EVENTS = 20000
SMP_LENGTHS = {1:7, 2:7, 3:17, 4:17, 5:2, 12:65, 13:17}
REPLIES = {1:2, 12:12, 3:3, 4:4, 13:13}
# Capture only non-secret pairing feature octets and failure reasons.
SAFE = {1:7, 2:7, 5:2}
LOGICAL = {12:'pairing_public_key_pkt', 3:'pairing_confirm_pkt',
           4:'pairing_random_pkt', 13:'pairing_dhkey_check_pkt'}
TIMELINE_RULES = {4, 5, 6, 7, 21, 22, 31}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def enabled():
    return os.environ.get(FLAG) == '1'


def frame(raw):
    """Decode the LL header and a *complete single-frame* plaintext SMP SDU.

    The payload digest excludes the LL sequence bits/CRC, since the dongle
    may set these at TX. Unknown or fragmented PDUs block logical inference.
    """
    raw = bytes(raw)
    if len(raw) < 9 or raw[5] != len(raw)-9:
        raise ValueError('inconsistent LL frame length')
    header = raw[:6]
    body = raw[6:-3]
    llid = header[4] & 3
    kind, code, safe = 'opaque', None, None
    if llid == 1 and not body:
        kind = 'empty'
    elif llid == 3 and body:
        kind, code = 'control', body[0]
    elif llid == 2 and len(body) >= 4:
        length = int.from_bytes(body[:2], 'little')
        if length == len(body)-4:
            if body[2:4] != b'\x06\x00':
                kind = 'other_channel'
            elif length:
                kind, code = 'smp', body[4]
                if SAFE.get(code) == length:
                    safe = body.hex()
    return {'header':header.hex(), 'payload_sha256':digest(body), 'frame_sha256':digest(raw),
            'kind':kind, 'code':code, 'safe_body':safe, 'safe_crc':raw[-3:].hex() if safe is not None else None}


def baseline_frame(raw):
    raw=bytes(raw)
    if len(raw)<9 or raw[5]!=len(raw)-9:
        raise ValueError('invalid baseline header')
    return {'header':raw[:6].hex(),'payload_sha256':digest(raw[6:-3]),
            'kind':'opaque','code':None,'safe_body':None,'safe_crc':None,'frame_sha256':digest(raw)}


def address(record):
    return int.from_bytes(bytes.fromhex(record['header'])[:4], 'little')


def sn(record):
    return (bytes.fromhex(record['header'])[4] >> 3) & 1


def nesn(record):
    return (bytes.fromhex(record['header'])[4] >> 2) & 1


def checked_frame(record, aa):
    if not isinstance(record, dict) or set(record) != {'header','payload_sha256','frame_sha256','kind','code','safe_body','safe_crc'}:
        raise ValueError('invalid timeline frame keys')
    if not isinstance(record['header'], str) or not re.fullmatch(r'[0-9a-f]{12}',record['header']):
        raise ValueError('invalid timeline header')
    if address(record) != aa or any(not isinstance(record[k],str) or not re.fullmatch(r'[0-9a-f]{64}',record[k]) for k in ('payload_sha256','frame_sha256')):
        raise ValueError('invalid timeline link or digest')
    h=bytes.fromhex(record['header']); length=h[5]; llid=h[4]&3
    kind,code,safe=record['kind'],record['code'],record['safe_body']
    if kind not in ('empty','control','smp','other_channel','opaque'):
        raise ValueError('invalid frame kind')
    if kind in ('smp','control'):
        if type(code) is not int or not 0<=code<=255 or llid != (2 if kind=='smp' else 3) or length < (5 if kind=='smp' else 1):
            raise ValueError('invalid command/header')
    elif code is not None:
        raise ValueError('unexpected command')
    if kind=='empty' and (llid!=1 or length!=0 or record['payload_sha256']!=digest(b'')):
        raise ValueError('invalid empty frame')
    if kind=='other_channel' and (llid!=2 or length<4):
        raise ValueError('invalid other-channel frame')
    if kind=='smp' and SAFE.get(code)==length-4:
        if not isinstance(safe,str) or not re.fullmatch(r'[0-9a-f]+',safe) or len(safe)!=2*length:
            raise ValueError('missing retained feature fields')
        body=bytes.fromhex(safe)
        crc=record['safe_crc']
        if not isinstance(crc,str) or not re.fullmatch(r'[0-9a-f]{6}',crc) or frame(h+body+bytes.fromhex(crc))!=record:
            raise ValueError('retained timeline fields do not match digest')
    elif safe is not None or record['safe_crc'] is not None:
        raise ValueError('unexpected retained payload')
    return record


class Timeline:
    """Recorder with bounded memory; any error prevents timeline verdicts."""
    def __init__(self, aa, previous_rx=None):
        self.aa=aa
        self.events=[]
        self.errors=0
        self.stopped=False
        if previous_rx is not None and address(previous_rx)==aa:
            self.add('baseline',previous_rx)

    def add(self, direction, value):
        if self.stopped:
            return
        if len(self.events)>=MAX_EVENTS:
            self.errors+=1
            self.stopped=True
            return
        self.events.append({'direction':direction,'value':value})

    def record(self, direction, raw):
        if self.stopped:
            return
        if len(raw)<4:
            self.errors+=1
            self.stopped=True
            return
        if int.from_bytes(raw[:4],'little')!=self.aa:
            return
        try:
            item=frame(raw)
            self.add(direction,item)
            # Never decode beyond observed encryption start/pause or termination.
            if item['kind']=='control' and item['code'] in (2,3,4,5,6,10,11):
                self.stopped=True
        except Exception:
            self.errors+=1
            self.stopped=True

    def snapshot(self):
        return {'format':1,'active_access_address':self.aa,'events':list(self.events),
                'capture_errors':self.errors}


def begin(sul):
    """Called only after the existing connection setup, no extra I/O."""
    driver=getattr(sul,'driver',None)
    if enabled() and getattr(driver,'oracle_timeline_enabled',False):
        driver.oracle_timeline=None
        try:
            pc=sul.packet_construction
            if pc.encrypted is False and pc.ll_enc.ll_encryption is False:
                driver.oracle_timeline=Timeline(pc.access_address,getattr(driver,'oracle_last_rx',None))
        except Exception:
            # Telemetry cannot change pairing outcome. No journal means no verdict.
            driver.oracle_timeline=None


def mark(sul, direction, value):
    timeline=getattr(getattr(sul,'driver',None),'oracle_timeline',None)
    if timeline is not None:
        try:
            timeline.add(direction,value)
        except Exception:
            timeline.errors+=1
            timeline.stopped=True


def finish(sul, trace):
    timeline=getattr(getattr(sul,'driver',None),'oracle_timeline',None)
    if timeline is not None:
        try:
            trace['oracle_timeline_v1']=timeline.snapshot()
        finally:
            sul.driver.oracle_timeline=None


def validate_journal(data):
    if not isinstance(data,dict) or set(data)!={'format','active_access_address','events','capture_errors'} or type(data['format']) is not int or data['format']!=1:
        raise ValueError('invalid timeline envelope')
    aa=data['active_access_address']; events=data['events']; errors=data['capture_errors']
    if type(aa) is not int or not 0<=aa<=0xffffffff or type(errors) is not int or errors<0 or not isinstance(events,list) or len(events)>MAX_EVENTS:
        raise ValueError('invalid timeline counters')
    for i,event in enumerate(events):
        if not isinstance(event,dict) or set(event)!={'direction','value'}:
            raise ValueError('invalid timeline event')
        d,v=event['direction'],event['value']
        if d in ('baseline','host_send','tx_echo','rx'):
            checked_frame(v,aa)
            if d=='baseline' and (i!=0 or v['kind']!='opaque'):
                raise ValueError('late baseline')
        elif d=='round_verified':
            if type(v) is not int or not 1<=v<=20:
                raise ValueError('invalid verified round marker')
        elif d=='target':
            if v is not True:
                raise ValueError('invalid target marker')
        else:
            raise ValueError('unknown timeline event direction')
    if sum(e['direction']=='target' for e in events)>1:
        raise ValueError('ambiguous target boundary')
    return data


def _identity(item):
    return (item['kind'],item['code'],item['payload_sha256'],bytes.fromhex(item['header'])[5])


def exchanges(data):
    """Return positive, distinct acknowledged exchanges and verified markers.

    A previous RX NESN matching the actual echoed SN must precede the echo;
    the response must change NESN. The same peer SN+payload is not a new
    response. No inference beyond an ambiguous/unsupported SMP occurrence.
    Never claims the journal is complete (dongle loss counters unavailable).
    """
    validate_journal(data)
    if data['capture_errors']:
        return [],[],None
    pairs=[]; verified=[]; target=None; last_rx=None; pending=None; echo=None; ack_i=None
    previous_smp=None
    for i,e in enumerate(data['events']):
        d,v=e['direction'],e['value']
        if d=='target':
            if pending is not None: break
            target=i
            continue
        if d=='round_verified':
            # Existing independent host f4 comparison, not a count of frames.
            if (pending is not None or target is not None or not pairs or pairs[-1]['code']!=4 or pairs[-1]['rx_i'] >= i or
                    v!=len(verified)+1 or sum(p['code']==4 for p in pairs)!=v or
                    (verified and pairs[-1]['rx_i']<=verified[-1]['pair']['rx_i'])):
                break
            verified.append({'round':v,'marker_i':i,'pair':pairs[-1]})
            continue
        if d=='baseline':
            last_rx=v
            continue
        if v['kind']=='opaque' or (v['kind']=='control' and v['code'] in (2,3,4,5,6,10,11)):
            break
        if d=='host_send':
            # The frozen prefix starts with LL Version/Feature/Length setup.
            # Ignore only these non-encryption setup controls before SMP starts.
            if not pairs and pending is None and v['kind']=='control' and v['code'] in (8,9,12,14,20,21):
                continue
            if pending is not None or v['kind']!='smp' or v['code'] not in REPLIES or bytes.fromhex(v['header'])[5]!=SMP_LENGTHS[v['code']]+4:
                break
            pending=(i,v); echo=None; ack_i=None
        elif d=='tx_echo':
            if v['kind']!='smp':
                # Auto-empty / control exchanges may advance the sequence bit;
                # do not use their acknowledgement to credit a pending SMP.
                if pending is not None and echo is not None and ack_i is None and sn(v)!=sn(echo[1]):
                    break
                continue
            if pending is None or _identity(v)!=_identity(pending[1]):
                break
            if echo is None:
                if last_rx is None or nesn(last_rx)!=sn(v): break
                echo=(i,v)
            elif sn(v)!=sn(echo[1]):
                break
        elif d=='rx':
            if echo is not None and ack_i is None and nesn(v)!=sn(echo[1]):
                ack_i=i
            # No interposed acknowledgement from a non-SMP response is needed:
            # The matching response can follow an earlier explicit ACK.
            if v['kind']=='smp':
                ident=(sn(v),_identity(v))
                if ident==previous_smp:
                    last_rx=v
                    continue
                if (last_rx is not None and last_rx['kind']=='smp' and sn(last_rx)==sn(v)):
                    break
                if (pending is None or echo is None or v['code']!=REPLIES[pending[1]['code']] or
                        bytes.fromhex(v['header'])[5]!=SMP_LENGTHS[v['code']]+4 or
                        ack_i is None):
                    break
                pairs.append({'code':pending[1]['code'],'host_i':pending[0],'tx_i':echo[0],
                              'rx_i':i,'ack_i':ack_i,'tx':echo[1],'rx':v})
                previous_smp=ident; pending=None; echo=None; ack_i=None
            last_rx=v
    return pairs,verified,target


def scoped_sequences(pairs, verified):
    """Recognize only positively observed canonical exchanges; no completion
    or method is inferred merely from the planned round or scenario label."""
    expected=[1,12]+[c for _ in range(20) for c in (3,4)]+[13]
    prefix=[]
    for p,want in zip(pairs,expected):
        if p['code']!=want:
            break
        # A replay of a previously observed logical payload is ambiguous.
        if p['code'] in (3,4) and any(q['code']==p['code'] and
                (q['rx']['payload_sha256']==p['rx']['payload_sha256'] or q['tx']['payload_sha256']==p['tx']['payload_sha256']) for q in prefix):
            break
        prefix.append(p)
    valid=[]
    for index,marker in enumerate(verified,1):
        pos=2+2*(index-1)+1
        if pos>=len(prefix) or marker['pair']!=prefix[pos] or marker['round']!=index:
            break
        valid.append(marker)
    return prefix,valid
