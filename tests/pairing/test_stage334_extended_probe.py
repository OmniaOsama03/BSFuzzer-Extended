"""Stage 3.3.4 safety regressions: offline, no RF and no LLM."""
import json
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts'),str(ROOT/'libs'),str(ROOT/'libs'/'boofuzz')]
import build_stage334_phase3_xml as overlay
from BSFuzz.srcs.Send_Packet import passkey_extended_probe as ep
from BSFuzz.srcs.Send_Packet import passkey_phase3_probe as phase3
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import MutationProbeError
import run_stage334_probe as runner


class FakePayload:
    def __init__(self, values):
        self.values = dict(values)
    def getfieldval(self, f):
        return self.values[f]
    def setfieldval(self, f, v):
        self.values[f] = v


class FakeSMHdr:
    def __init__(self, payload, target):
        self.payload,self.target=payload,target


class FakePacket:
    def __init__(self, target):
        self.target=target
        info=ep.FIELD_TARGETS[target]
        if info.layer=='SM_Confirm':
            self.payload=FakePayload({'confirm':b'Q'*16})
        elif info.layer=='SM_Public_Key':
            self.payload=FakePayload({'key_x':b'X'*32,'key_y':b'Y'*32})
        elif info.layer=='SM_Pairing_Request':
            self.payload=FakePayload(dict(zip(
                ('iocap','oob','authentication','max_key_size','initiator_key_distribution','responder_key_distribution'),
                (4,0,0x2d,16,15,15))))
        self.hdr=FakeSMHdr(self.payload,target)
    def haslayer(self, layer):
        return layer in (ep.FIELD_TARGETS[self.target].layer,'SM_Hdr')
    def getlayer(self, layer):
        return self.hdr if layer=='SM_Hdr' else self.payload


def fake_raw(x):
    if isinstance(x,FakePacket):
        return b'FULL' + fake_raw(x.hdr) + b'END'
    if isinstance(x,FakeSMHdr):
        if x.target=='confirm':
            return b'\x03'+x.payload.values['confirm']
        if x.target.startswith('public_key'):
            return b'\x0c'+x.payload.values['key_x']+x.payload.values['key_y']
        return b'\x01'+bytes(x.payload.values[n] for n in (
            'iocap','oob','authentication','max_key_size','initiator_key_distribution','responder_key_distribution'))
    raise ValueError('unexpected fake raw')


class FakeDriver:
    def __init__(self): self.sent=[]
    def send(self,pkt,**kw):self.sent.append(pkt)


class FakeSUL:
    def __init__(self, target):
        self.target=target
        self.passkey_entry=True
        self.iat=1
        self.return_handle_layer=['ll_pkts','smp_pkts']
        self.driver=FakeDriver()
        self.passkey_progress={'verified_rounds':0}
        self.passkey_reference_rx_stats=[]
        self.packet_construction=types.SimpleNamespace(
            encrypted=False,ll_enc=types.SimpleNamespace(ll_encryption=False),
            sm=types.SimpleNamespace(passkey_round=0,peer_confirm_ok=[],
                prsp=b'\x02'+b'\x00'*6,device_public_key_x=b'X'*32))
    def get_packet(self,name):
        if name!=ep.FIELD_TARGETS[self.target].packet:
            raise AssertionError('wrong constructed packet')
        return FakePacket(self.target)


def fake_replay(sul, prefix, canonical):
    assert list(prefix)==list(canonical[:len(prefix)])
    r=prefix.count('smp_pairing_random_pkt')
    sul.passkey_progress['verified_rounds']=r
    sul.packet_construction.sm.passkey_round=r
    sul.packet_construction.sm.peer_confirm_ok=[True]*r


def fake_scapy():
    return patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
        'scapy.compat':types.SimpleNamespace(raw=fake_raw)})


class TestExtendedEarly(unittest.TestCase):
    def test_exact_twenty_confirm_injection_points(self):
        for n in range(1,21):
            with self.subTest(round=n):
                p=ep.select_early_point('confirm',n)
                self.assertEqual(p.prefix.count('smp_pairing_random_pkt'),n-1)
                self.assertEqual(ep.STAGE31_PREFIX[p.token_index],'smp_pairing_confirm_pkt')
                self.assertEqual(p.prefix,tuple(ep.STAGE31_PREFIX[:p.token_index]))
    def test_reject_confusing_round_or_unknown_field(self):
        for tgt,round_ in [('confirm',None),('confirm',0),('confirm',21),('confirm',True),
                           ('request_authentication',1),('public_key_x',1),('fake',None)]:
            with self.subTest(tgt=tgt,round=round_),self.assertRaises(ValueError):
                ep.select_early_point(tgt,round_)
    def test_other_points_are_canonical(self):
        for t in ep.FIELD_TARGETS:
            if t=='confirm': continue
            p=ep.select_early_point(t,None)
            self.assertEqual(p.prefix,tuple(ep.STAGE31_PREFIX[:p.token_index]))
    def test_original_seed_exact_size_with_original_width_policy(self):
        for t,info in ep.FIELD_TARGETS.items():
            seed=[info.packet,info.layer,info.field,'77'*info.length]
            self.assertEqual(ep.validate_exact_seed(seed,target=t,xml_width=8*info.length),b'\x77'*info.length)
            with self.assertRaises(MutationProbeError):
                ep.validate_exact_seed(seed,target=t,xml_width='Packet not found: '+info.layer)
            with self.assertRaises(MutationProbeError):
                ep.validate_exact_seed(seed,target=t,xml_width=8*info.length+8)
            if info.length>1:
                with self.assertRaises(MutationProbeError):
                    ep.validate_exact_seed(seed[:3]+['00'],target=t,xml_width=8*info.length)
    def test_refuse_seed_wrong_field_even_if_same_length(self):
        info=ep.FIELD_TARGETS['public_key_y']
        with self.assertRaises(MutationProbeError):
            ep.validate_exact_seed([info.packet,info.layer,'key_x','ff'*32],target='public_key_y',xml_width=256)
    def test_only_approved_smp_slice_changes_for_each_target(self):
        for t,info in ep.FIELD_TARGETS.items():
            with self.subTest(target=t):
                s=FakeSUL(t)
                before=dict(s.packet_construction.sm.__dict__)
                with fake_scapy():
                    pkt,e=ep._make_payload(s,target=t,seed_bytes=b'\x33'*info.length)
                    b=fake_raw(pkt.getlayer('SM_Hdr'))
                self.assertEqual(b[info.smp_offset:info.smp_offset+info.length],b'\x33'*info.length)
                self.assertTrue(e['only_approved_smp_payload_bytes_changed'])
                self.assertEqual(s.packet_construction.sm.__dict__,before)
    def test_equal_reference_does_not_transmit(self):
        s=FakeSUL('confirm')
        with fake_scapy(),self.assertRaises(MutationProbeError):
            ep._make_payload(s,target='confirm',seed_bytes=b'Q'*16)
        self.assertEqual(s.driver.sent,[])
    def test_failed_prefix_never_constructs_or_transmits(self):
        s=FakeSUL('confirm');p=ep.select_early_point('confirm',2)
        def bad(*a):raise RuntimeError('offline_prefix_failure')
        with patch.object(ep,'replay_passkey_prefix',bad):
            res=ep.execute_early(s,point=p,seed_bytes=b'\x33'*16,
                                 stage_timeout=1,observation_timeout=.01)
        self.assertEqual(res['status'],'not_completed')
        self.assertEqual(res['mutation_transmission'],'not_attempted')
        self.assertEqual(s.driver.sent,[])
    def test_live_probe_one_send_then_stop_after_observation(self):
        for t in ('confirm','public_key_x','request_authentication'):
            p=ep.select_early_point(t,1 if t=='confirm' else None)
            s=FakeSUL(t)
            def observe(sul,*,timeout_seconds):
                self.assertEqual(len(sul.driver.sent),1)
                return {'outcome':'mock_device_seen','spec_validation':'not_evaluated'}
            with fake_scapy(),patch.object(ep,'replay_passkey_prefix',fake_replay):
                res=ep.execute_early(s,point=p,seed_bytes=b'\x33'*ep.FIELD_TARGETS[t].length,
                                     stage_timeout=1,observation_timeout=.1,observer=observe)
            self.assertEqual(res['status'],'observation_recorded')
            self.assertEqual(res['mutation_transmission'],'attempted')
            self.assertTrue(res['driver_send_returned'])
            self.assertEqual(len(s.driver.sent),1)
            self.assertEqual(res['continuation'],'none_after_mutation')
    def test_round20_confirm_uses_19_verified_rounds(self):
        s=FakeSUL('confirm');pt=ep.select_early_point('confirm',20)
        with fake_scapy(),patch.object(ep,'replay_passkey_prefix',fake_replay):
            r=ep.execute_early(s,point=pt,seed_bytes=b'\x33'*16,
                    stage_timeout=1,observation_timeout=.1,
                    observer=lambda *_args,**_kw:{'outcome':'mock_no_verdict'})
        self.assertEqual(r['prefix_verified_rounds'],19)
        self.assertEqual(r['status'],'observation_recorded')
        self.assertEqual(len(s.driver.sent),1)
    def test_driver_exception_is_not_mistaken_for_returned_send(self):
        s=FakeSUL('confirm');pt=ep.select_early_point('confirm',1)
        def fails(*args):raise RuntimeError('dongle_failed')
        s.driver.send=fails
        with fake_scapy(),patch.object(ep,'replay_passkey_prefix',fake_replay):
            r=ep.execute_early(s,point=pt,seed_bytes=b'\x33'*16,
                    stage_timeout=1,observation_timeout=.1)
        self.assertEqual(r['status'],'not_completed')
        self.assertEqual(r['mutation_transmission'],'attempted')
        self.assertFalse(r['driver_send_returned'])
    def test_no_observer_success_claim_on_receive_exception(self):
        s=FakeSUL('confirm');pt=ep.select_early_point('confirm',1)
        def fail_observer(*_a,**_kw):raise RuntimeError('RX_error')
        with fake_scapy(),patch.object(ep,'replay_passkey_prefix',fake_replay):
            r=ep.execute_early(s,point=pt,seed_bytes=b'\x33'*16,
                    stage_timeout=1,observation_timeout=.1,observer=fail_observer)
        self.assertEqual(r['mutation_transmission'],'attempted')
        self.assertTrue(r['driver_send_returned'])
        self.assertEqual(r['status'],'not_completed')
        self.assertEqual(r['error_reason'],'RuntimeError')
    def test_temporary_strict_receive_properties_are_restored(self):
        s=FakeSUL('confirm');pt=ep.select_early_point('confirm',1)
        s.passkey_strict_receive=False
        s.passkey_response_timeout_seconds=123.0
        with fake_scapy(),patch.object(ep,'replay_passkey_prefix',fake_replay):
            r=ep.execute_early(s,point=pt,seed_bytes=b'\x33'*16,
                    stage_timeout=1,observation_timeout=.1,
                    observer=lambda *_args,**_kw:{'outcome':'mock'})
        self.assertFalse(s.passkey_strict_receive)
        self.assertEqual(s.passkey_response_timeout_seconds,123.0)
        self.assertEqual(r['status'],'observation_recorded')

    def test_wrong_canonical_point_is_rejected_before_radio(self):
        s=FakeSUL('confirm')
        bad=ep.EarlyPoint('confirm',1,200,tuple())
        with self.assertRaises(MutationProbeError):
            ep.execute_early(s,point=bad,seed_bytes=b'\x33'*16,
                             stage_timeout=1,observation_timeout=1)
        self.assertEqual(len(s.driver.sent),0)


class TestPhase3Boundaries(unittest.TestCase):
    def test_phase3_original_seed_and_exact_width(self):
        seed=list(phase3.PHASE3_TARGET)+['01'*16]
        self.assertEqual(phase3.validate_irk_seed(seed,128),b'\x01'*16)
        for invalid,width in [(seed,256),(seed[:3]+['01'*24],128),
                              (seed[:2]+['csrk',seed[3]],128)]:
            with self.assertRaises(MutationProbeError):
                phase3.validate_irk_seed(invalid,width)
    def test_phase3_session_refuses_bad_bytes(self):
        for bad in ('a'*16,b'\x01'*15,b'\x02'*17):
            with self.assertRaises(ValueError):
                phase3.Phase3IRKMutationSession(object(),mutation_bytes=bad)
    def test_phase3_requires_actual_negotiated_first_irk(self):
        s=types.SimpleNamespace()
        s.packet_construction=types.SimpleNamespace(
            encrypted=True,ll_enc=types.SimpleNamespace(ll_encryption=True))
        session=phase3.Phase3IRKMutationSession(s,mutation_bytes=b'\x11'*16)
        session.record.responder_dhkey_verified=True
        session.record.encryption_verified=True
        # scapy import appears first in the method; use fake module stubs
        fake_ble=types.ModuleType('scapy.layers.bluetooth4LE')
        fake_ble.BTLE=fake_ble.BTLE_DATA=object()
        fake_bt=types.ModuleType('scapy.layers.bluetooth')
        fake_bt.L2CAP_Hdr=fake_bt.SM_Hdr=fake_bt.SM_Identity_Information=object()
        stub={'scapy':types.ModuleType('scapy'),
              'scapy.compat':types.SimpleNamespace(raw=fake_raw),
              'scapy.layers':types.ModuleType('scapy.layers'),
              'scapy.layers.bluetooth4LE':fake_ble,
              'scapy.layers.bluetooth':fake_bt}
        with patch.dict(sys.modules,stub):
            with self.assertRaises(MutationProbeError):
                session._send_initiator_distribution(tuple())
        self.assertEqual(session.injection['mutation_transmission'],'not_attempted')
    def test_intentional_phase3_halt_does_not_claim_reference_success(self):
        session=phase3.Phase3IRKMutationSession(types.SimpleNamespace(),
                                               mutation_bytes=b'\x11'*16)
        session.injection.update(driver_send_returned=True,
                                  reference_terminated_intentionally=True,
                                  mutation_transmission='attempted')
        fake=types.SimpleNamespace(status='error',error_reason='_IntentionalStopAfterInjection',
           stage='error',rounds_verified=20,responder_dhkey_verified=True,
           encryption_verified=True,received_key_messages=['SM_Identity_Information'],
           events=[],passkey_receive_diagnostics=[])
        with patch.object(session,'run',return_value=fake):
            r=session.run_probe()
        self.assertEqual(r['status'],'phase3_mutation_sent_host_only')
        self.assertFalse(r['reference_phase3_host_complete'])
        self.assertFalse(r['device_authentication_verified'])
        self.assertEqual(r['continuation'],'intentionally_stopped_before_remaining_initiator_keys')
    def test_phase3_unknown_failure_is_not_translated_into_success(self):
        session=phase3.Phase3IRKMutationSession(types.SimpleNamespace(),
                                               mutation_bytes=b'\x11'*16)
        fake=types.SimpleNamespace(status='error',error_reason='UnknownFail',
           stage='error',rounds_verified=20,responder_dhkey_verified=True,
           encryption_verified=True,received_key_messages=[],
           events=[],passkey_receive_diagnostics=[])
        with patch.object(session,'run',return_value=fake):
            r=session.run_probe()
        self.assertEqual(r['status'],'not_completed')
        self.assertEqual(r['mutation_transmission'],'not_attempted')
    def test_no_state_mutations_implicitly_enabled(self):
        self.assertFalse(any(t.startswith('state') for t in runner.ALL_TARGETS))
    def test_phase3_one_encryption_and_one_driver_send_no_suffix(self):
        """Exercise the deliberate encrypted-injection stop using fake Scapy."""
        class Layer:
            def __init__(self, name, **fields):
                self.name,self.fields=name,fields
            def __truediv__(self, other):
                return Frame([self,other])
            def getfieldval(self, field):
                return self.fields[field]
            def setfieldval(self, field, value):
                self.fields[field]=value
        class Frame:
            def __init__(self, layers):self.layers=layers
            def __truediv__(self, other):
                return Frame(self.layers+[other])
            def getlayer(self, name):
                matches=[v for v in self.layers if v.name==name]
                return matches[0] if matches else None
            def haslayer(self,name):
                return self.getlayer(name) is not None
        def constructor(name):
            return lambda **kw:Layer(name,**kw)
        def raw_packet(value):
            if isinstance(value,Frame):
                hdr=value.getlayer('SM_Hdr')
                payload=value.getlayer('SM_Identity_Information')
                if hdr and payload:return b'FULL'+bytes([0x08])+payload.fields['irk']
                return b'ENCRYPTED'
            if isinstance(value,Layer) and value.name=='SM_Hdr':
                return b'\x08'+b'\x56'*16  # overwritten below for clear layer context
            return b'IRK'
        def fake_raw_with_irks(value):
            if isinstance(value,Layer) and value.name=='SM_Hdr':
                return b'\x08'+_state['clear'].getlayer('SM_Identity_Information').fields['irk']
            return raw_packet(value)
        _state={}
        real_frame=Frame
        def fake_identity(**kw):return Layer('SM_Identity_Information',**kw)
        class JoinLayer(Layer):
            def __truediv__(self,other):
                result=super().__truediv__(other)
                _state['clear']=result
                return result
        # Track cumulative / operations so the raw(SM_Hdr) call sees the clear frame.
        def joiner(name):return lambda **kw:JoinLayer(name,**kw)
        btle=types.ModuleType('scapy.layers.bluetooth4LE')
        btle.BTLE=joiner('BTLE');btle.BTLE_DATA=joiner('BTLE_DATA')
        bt=types.ModuleType('scapy.layers.bluetooth')
        bt.L2CAP_Hdr=joiner('L2CAP_Hdr');bt.SM_Hdr=joiner('SM_Hdr');bt.SM_Identity_Information=fake_identity
        # Frame __truediv__ stores final reference to the fully constructed clear frame.
        old_div=Frame.__truediv__
        def store(self,other):
            result=old_div(self,other)
            _state['clear']=result
            return result
        Frame.__truediv__=store
        stubs={'scapy':types.ModuleType('scapy'),
               'scapy.compat':types.SimpleNamespace(raw=fake_raw_with_irks),
               'scapy.layers':types.ModuleType('scapy.layers'),
               'scapy.layers.bluetooth4LE':btle,
               'scapy.layers.bluetooth':bt}
        sent=[];encrypt_count=[]
        irk=b'\x56'*16
        def encrypt(clear):
            encrypt_count.append(1)
            self.assertEqual(clear.getlayer('SM_Identity_Information').fields['irk'],b'\x33'*16)
            return Frame([Layer('BTLE_DATA')])  # encrypted, opaque
        pc=types.SimpleNamespace(encrypted=True, access_address=0x777,
            ll_enc=types.SimpleNamespace(ll_encryption=True,get_irk=lambda:irk),
            encryption_check=encrypt)
        sul=types.SimpleNamespace(packet_construction=pc,
            driver=types.SimpleNamespace(send=lambda pkt,**kw:sent.append(pkt)))
        s=phase3.Phase3IRKMutationSession(sul,mutation_bytes=b'\x33'*16)
        s.record.responder_dhkey_verified=True
        s.record.encryption_verified=True
        with patch.dict(sys.modules,stubs),self.assertRaises(phase3._IntentionalStopAfterInjection):
            s._send_initiator_distribution(('SM_Identity_Information','SM_Identity_Address_Information'))
        self.assertEqual(len(encrypt_count),1)
        self.assertEqual(len(sent),1)
        self.assertTrue(s.injection['driver_send_returned'])
        self.assertTrue(s.injection['reference_terminated_intentionally'])
        self.assertEqual(s.injection['mutation_transmission'],'attempted')

    def test_phase3_is_one_payload_target_not_legacy_ltk(self):
        self.assertEqual(phase3.PHASE3_TARGET,
                         ('identity_information_pkt','SM_Identity_Information','irk'))


class TestPhase3MetadataOverlay(unittest.TestCase):
    def make_fixture(self,root,*,bad_second=False):
        source=root/'data'/'sem_seed'
        source.mkdir(parents=True)
        (source/'merged.xml').write_text('<root><packet name="Original"><field name="a"><field_bit_length>8</field_bit_length></field></packet></root>')
        for filename,width in [('merged copy.xml','128'),('smp_layer.xml','64' if bad_second else '128')]:
            (source/filename).write_text('<root><packet name="SM_Identity_Information"><field name="irk"><field_bit_length>'+width+'</field_bit_length></field></packet></root>')
        base=root/'base.xml'
        root_xml=ET.Element('root')
        root_xml.append(ET.parse(source/'merged.xml').getroot()[0])
        for name in overlay.LAYERS_EXPECTED:
            ET.SubElement(root_xml,'packet',name=name)
        ET.ElementTree(root_xml).write(base,encoding='utf-8')
        return base
    def test_irk_metadata_overlay_preserves_old_xml_and_records_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo'
            root.mkdir()
            base=self.make_fixture(root)
            out=root.parent/'output'
            with patch.object(overlay,'ROOT',root):
                generated=overlay.build(base_xml=base,out_dir=out)
            self.assertTrue(generated.exists())
            self.assertEqual(len(ET.parse(generated).getroot().findall(
                './/packet[@name="SM_Identity_Information"]')),1)
            self.assertNotIn('SM_Identity_Information',base.read_text())
            prov=json.loads((out/'phase3_xml_provenance.json').read_text())
            self.assertEqual(prov['candidate_sha256'],overlay.sha(generated))
            self.assertEqual(prov['new_field_width_bits'],128)
            self.assertEqual(len(ET.parse(base).getroot()),len(overlay.LAYERS_EXPECTED)+1)
            with patch.object(overlay,'ROOT',root),self.assertRaises(FileExistsError):
                overlay.build(base_xml=base,out_dir=out)
    def test_irk_metadata_disagreement_fails_without_output(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            base=self.make_fixture(root,bad_second=True)
            with patch.object(overlay,'ROOT',root),self.assertRaises(ValueError):
                overlay.build(base_xml=base,out_dir=root.parent/'no_output')
            self.assertFalse((root.parent/'no_output').exists())
    def test_overlay_rejects_baseline_field_change(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo';root.mkdir();base=self.make_fixture(root)
            text=base.read_text().replace('<field_bit_length>8</field_bit_length>',
                                         '<field_bit_length>16</field_bit_length>')
            base.write_text(text)
            with patch.object(overlay,'ROOT',root),self.assertRaises(ValueError):
                overlay.build(base_xml=base,out_dir=root.parent/'reject')
            self.assertFalse((root.parent/'reject').exists())


if __name__=='__main__':unittest.main()
