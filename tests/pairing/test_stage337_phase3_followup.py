"""Offline tests for opt-in encrypted Phase 3 Identity Address continuation."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts'),str(ROOT/'libs')]
from BSFuzz.srcs.Send_Packet import passkey_phase3_followup as follow
from BSFuzz.srcs.Send_Packet import passkey_phase3_probe as base
from BSFuzz.srcs.Send_Packet.passkey_mutation_probe import MutationProbeError
import run_stage334_probe as runner
import review_stage337_phase3 as verifier


class Layer:
    def __init__(self,**kwargs):self.__dict__.update(kwargs)
    def __truediv__(self,other):
        if isinstance(self,Packet):return Packet([self]+other.layers)
        return Packet([self,other])
    def getlayer(self,x):return self


class Packet:
    def __init__(self,layers):self.layers=layers
    def __truediv__(self,other):
        if isinstance(other,Packet):return Packet(self.layers+other.layers)
        return Packet(self.layers+[other])
    def haslayer(self,x):
        if isinstance(x,str):return x=='BTLE_DATA' and any(l.__class__.__name__=='BTLE_DATA' for l in self.layers)
        return any(isinstance(l,x) for l in self.layers)
    def getlayer(self,x):
        if x=='SM_Hdr':return self
        raise AssertionError(x)


def make_named_layer(name):return type(name,(Layer,),{})
BTLE=make_named_layer('BTLE')
BTLE_DATA=make_named_layer('BTLE_DATA')
L2CAP_Hdr=make_named_layer('L2CAP_Hdr')
SM_Hdr=make_named_layer('SM_Hdr')
SM_Identity_Address_Information=make_named_layer('SM_Identity_Address_Information')


def raw(frame):
    if isinstance(frame,types.SimpleNamespace):
        return b'fake_encrypted_radio_frame'
    if isinstance(frame,Packet):
        for l in frame.layers:
            if isinstance(l,SM_Identity_Address_Information):
                addr=bytes.fromhex(l.address.replace(':',''))
                return b'\x09'+bytes([l.atype])+addr
        return b'fake_encrypted_radio_frame'
    raise TypeError('unexpected fake')


def fake_scapy():
    return patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
       'scapy.compat':types.SimpleNamespace(raw=raw),
       'scapy.layers':types.ModuleType('scapy.layers'),
       'scapy.layers.bluetooth4LE':types.SimpleNamespace(BTLE=BTLE,BTLE_DATA=BTLE_DATA),
       'scapy.layers.bluetooth':types.SimpleNamespace(L2CAP_Hdr=L2CAP_Hdr,
           SM_Hdr=SM_Hdr,SM_Identity_Address_Information=SM_Identity_Address_Information)})


class Driver:
    def __init__(self,fail=False):self.sent=[];self.fail=fail
    def send(self,packet,**kw):
        self.sent.append(packet)
        if self.fail:raise OSError('simulated radio send failure')


class FakePC:
    access_address=0x123
    encrypted=True
    def __init__(self):
        self.ll_enc=types.SimpleNamespace(ll_encryption=True)
        self.encrypt_count=0
    def encryption_check(self,frame):
        self.encrypt_count+=1
        return types.SimpleNamespace(haslayer=lambda l:l=='BTLE_DATA')


class TestPhase3Address(unittest.TestCase):
    def make(self,*,fail=False,encrypted=True):
        sul=types.SimpleNamespace(master_address='c0:11:22:33:44:55',iat=1,
              driver=Driver(fail),packet_construction=FakePC())
        sul.packet_construction.encrypted=encrypted
        dummy=follow.Phase3IRKAddressFollowupSession.__new__(follow.Phase3IRKAddressFollowupSession)
        dummy.sul=sul
        dummy.injection={'driver_send_returned':True}
        dummy.record=types.SimpleNamespace(encryption_verified=True)
        dummy.followup={'transmission':'not_attempted','driver_send_returned':False,
                        'encrypted_once':False,'further_distribution_sent':False,
                        'expected_initiator_distribution':[
                         'SM_Identity_Information','SM_Identity_Address_Information']}
        dummy._received_failed=lambda:False
        return dummy
    def test_exactly_one_original_encrypted_address_after_parent_IRK_sentinel(self):
        session=self.make()
        with fake_scapy(),patch.object(base.Phase3IRKMutationSession,
             '_send_initiator_distribution',side_effect=base._IntentionalStopAfterInjection):
            with self.assertRaises(base._IntentionalStopAfterInjection):
                session._send_initiator_distribution((
                   'SM_Identity_Information','SM_Identity_Address_Information'))
        self.assertEqual(session.sul.packet_construction.encrypt_count,1)
        self.assertEqual(len(session.sul.driver.sent),1)
        self.assertTrue(session.followup['driver_send_returned'])
        self.assertTrue(session.followup['encrypted_once'])
        self.assertFalse(session.followup['further_distribution_sent'])
        self.assertEqual(len(session.followup['reference_smp_sha256']),64)
    def test_wrong_negotiated_distribution_blocks_before_IRK(self):
        session=self.make()
        with patch.object(base.Phase3IRKMutationSession,
             '_send_initiator_distribution',side_effect=AssertionError('called')):
            with self.assertRaises(MutationProbeError):
                session._send_initiator_distribution(('SM_Identity_Information',))
        self.assertEqual(session.sul.driver.sent,[])
    def test_false_encryption_state_blocks_before_original_address_send(self):
        session=self.make(encrypted=False)
        with fake_scapy(),patch.object(base.Phase3IRKMutationSession,
             '_send_initiator_distribution',side_effect=base._IntentionalStopAfterInjection):
            with self.assertRaises(MutationProbeError):
                session._send_initiator_distribution((
                    'SM_Identity_Information','SM_Identity_Address_Information'))
        self.assertEqual(session.sul.driver.sent,[])
    def test_failed_driver_return_not_mistaken_for_completed_address(self):
        session=self.make(fail=True)
        with fake_scapy(),patch.object(base.Phase3IRKMutationSession,
             '_send_initiator_distribution',side_effect=base._IntentionalStopAfterInjection):
            with self.assertRaises(OSError):
                session._send_initiator_distribution((
                   'SM_Identity_Information','SM_Identity_Address_Information'))
        self.assertTrue(session.followup['transmission']=='attempted')
        self.assertFalse(session.followup['driver_send_returned'])
        self.assertEqual(len(session.sul.driver.sent),1)
    def test_run_probe_accepts_status_only_when_followup_completed(self):
        session=self.make()
        session.followup['encrypted_once']=True
        session.followup['driver_send_returned']=True
        with patch.object(base.Phase3IRKMutationSession,'run_probe',return_value={
            'status':'phase3_mutation_sent_host_only'}):
            result=session.run_probe()
        self.assertEqual(result['status'],'phase3_mutation_and_address_sent_host_only')
        self.assertFalse(result['device_authentication_verified'])
        self.assertFalse(result['reference_phase3_host_complete'])
        self.assertEqual(result['continuation'],
             'one_unmutated_encrypted_identity_address_after_mutated_irk')
    def test_run_probe_rejects_status_without_address_send(self):
        session=self.make()
        with patch.object(base.Phase3IRKMutationSession,'run_probe',return_value={
            'status':'phase3_mutation_sent_host_only'}):
            result=session.run_probe()
        self.assertEqual(result['status'],'not_completed')
    def test_invalid_target_flag_rejected_before_radio(self):
        with self.assertRaises(SystemExit):
            runner.main(['--plan','--plan-dir','/does-not-matter',
                         '--target','confirm','--round','1','--seed-index','85',
                         '--phase3-followup-address'])


class TestEncryptedFollowupVerifier(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.xml=self.root/'metadata.xml';self.xml.write_text('<xml/>')
        self.original=['identity_information_pkt','SM_Identity_Information',
                       'irk','55'*16]
        self.plan={
            'schema_version':1,
            'kind':'stage334_explicit_one_original_smp_field_development_probe',
            'target':'phase3_identity_irk',
            'original_mutation':self.original,
            'sources_sha256':{'srcs/Send_Packet/passkey_phase3_followup.py':
                hashlib.sha256((ROOT/'srcs/Send_Packet/passkey_phase3_followup.py').read_bytes()).hexdigest(),
                **{f'{p.relative_to(ROOT)}':hashlib.sha256(p.read_bytes()).hexdigest() for p in (
                    ROOT/'scripts/run_stage334_probe.py',
                    ROOT/'scripts/run_stage335_validation.py',
                    ROOT/'scripts/plan_stage33_mutations.py',
                    ROOT/'srcs/Send_Packet/passkey_complete.py',
                    ROOT/'srcs/Send_Packet/passkey_prefix.py',
                    ROOT/'srcs/Send_Packet/passkey_phase3_probe.py',
                    ROOT/'srcs/Send_Packet/passkey_mutation_probe.py',
                    ROOT/'srcs/Send_Packet/Bluetooth_SUL.py',
                    ROOT/'srcs/Send_Packet/Packet_Constuction.py',
                    ROOT/'srcs/Send_Packet/BLE_SMP.py')}},
            'policy':{'phase3_followup_address_enabled':True},
            'xml':{'selection':'explicit_development_override',
                   'path':str(self.xml),'sha256':hashlib.sha256(self.xml.read_bytes()).hexdigest()}}
        self.trace={
            'status':'phase3_mutation_and_address_sent_host_only',
            'prefix_verified_rounds':20,'responder_dhkey_verified':True,
            'encryption_verified':True,
            'mutation_evidence':{'payload_verified':True,
               'encrypted_frame_constructed':True,'driver_send_returned':True,
               'mutation_transmission':'attempted',
               'mutated_irk_sha256':hashlib.sha256(bytes.fromhex('55'*16)).hexdigest()},
            'phase3_identity_address_followup_evidence':{
              'expected_initiator_distribution':['SM_Identity_Information',
                                                   'SM_Identity_Address_Information'],
              'transmission':'attempted','driver_send_returned':True,
              'encrypted_once':True,'further_distribution_sent':False,
              'encrypted_frame_sha256':'a'*64,'reference_smp_sha256':'b'*64},
            'continuation':'one_unmutated_encrypted_identity_address_after_mutated_irk',
            'reference_phase3_host_complete':False,
            'device_authentication_verified':False,
            'central_address_for_esp32_correlation':'c0:11:22:33:44:55'}
        self.save()
    def tearDown(self):self.temp.cleanup()
    def save(self):
        (self.root/'plan.json').write_text(json.dumps(self.plan))
        (self.root/'probe_result.json').write_text(json.dumps(self.trace))
    def review(self,address=None):
        with patch('run_stage335_validation.review_original_indices',
                   return_value={'phase3_irk':{'original_seed':self.original}}):
            return verifier.review(self.root,esp32_address=address)
    def test_good_host_without_device_claim(self):
        r=self.review()
        self.assertEqual(r['host_mechanism'],'PASS')
        self.assertEqual(r['device_address_correlation'],'PENDING_EXTERNAL_LOG')
        self.assertEqual(r['decoded_mutated_IRK_at_ESP32'],'NOT_PROVEN')
    def test_matching_esp32_address_correlated_without_spec_claim(self):
        r=self.review('c0:11:22:33:44:55')
        self.assertEqual(r['device_address_correlation'],'MATCH')
        self.assertEqual(r['device_spec_verdict'],'NOT_EVALUATED')
    def test_wrong_address_rejected(self):
        with self.assertRaises(verifier.ReviewError):
            self.review('c0:11:22:33:44:56')
    def test_wrong_seed_rejected(self):
        self.plan['original_mutation'][-1]='aa'*16;self.save()
        with self.assertRaises(verifier.ReviewError):self.review()
    def test_missing_driver_send_rejected(self):
        self.trace['phase3_identity_address_followup_evidence']['driver_send_returned']=False
        self.save()
        with self.assertRaises(verifier.ReviewError):self.review()
    def test_missing_encryption_rejected(self):
        self.trace['encryption_verified']=False;self.save()
        with self.assertRaises(verifier.ReviewError):self.review()
    def test_false_reference_completion_rejected(self):
        self.trace['reference_phase3_host_complete']=True;self.save()
        with self.assertRaises(verifier.ReviewError):self.review()
    def test_old_or_modified_runtime_source_rejected(self):
        self.plan['sources_sha256']['srcs/Send_Packet/passkey_phase3_followup.py']='f'*64
        self.save()
        with self.assertRaises(verifier.ReviewError):self.review()
    def test_xml_source_drift_rejected(self):
        self.xml.write_text('<xml><new/></xml>')
        with self.assertRaises(verifier.ReviewError):self.review()


if __name__=='__main__':unittest.main()
