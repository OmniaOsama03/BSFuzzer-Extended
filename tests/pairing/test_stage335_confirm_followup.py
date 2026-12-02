"""Controlled mutated Confirm + one original Random. Entirely offline mock tests."""
from __future__ import annotations

from pathlib import Path
import hashlib
import sys
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
from BSFuzz.srcs.Send_Packet import passkey_confirm_followup as mod
import run_stage334_probe as runner


class FakeLayer:
    def __init__(self, name, value):self.name,self.value=name,value
    def getfieldval(self, field):
        assert field in ('random','confirm')
        return self.value


class FakeFrame:
    def __init__(self, layers, *, access=0x123, value=b'P'*16):
        self.layers,self.access_addr,self.value=set(layers),access,value
    def haslayer(self, layer):return layer in self.layers
    def getlayer(self, layer):
        assert layer=='SM_Confirm'
        return FakeLayer(layer,self.value)


class FakePacket:
    def __init__(self, random):
        self.random=random
    def haslayer(self, layer):return layer in ('SM_Random','SM_Hdr')
    def getlayer(self, layer):return FakeLayer(layer,self.random)


def fake_raw(value):
    if isinstance(value,FakePacket):return b'BTLE' + b'\x04' + value.random + b'CRC'
    if isinstance(value,FakeLayer):return b'\x04'+value.value
    raise ValueError(type(value).__name__)


class FakeDriver:
    def __init__(self):self.sent=[]
    def send(self,packet):self.sent.append(packet)
    def raw_receive(self):return None


class FakePC:
    def __init__(self,*,mrnd=b'B'*16):
        self.access_address=0x123
        self.encrypted=False
        self.ll_enc=types.SimpleNamespace(ll_encryption=False)
        self.sm=types.SimpleNamespace(mrnd=mrnd,peer_confirm=None)
        self.received=[]
    def receive_packet_handler(self,packet):
        self.received.append(packet)
        if packet.haslayer('SM_Confirm'):
            self.sm.peer_confirm=packet.value


class FakeSUL:
    def __init__(self,*,mrnd=b'B'*16,packet_random=None):
        self.passkey_entry=True
        self.packet_construction=FakePC(mrnd=mrnd)
        self.driver=FakeDriver()
        self.get_packet_calls=[]
        self.packet_random=packet_random
    def get_packet(self,name):
        self.get_packet_calls.append(name)
        assert name=='pairing_random_pkt'
        return FakePacket(self.packet_random if self.packet_random is not None else self.packet_construction.sm.mrnd)


class Time:
    def __init__(self):self.i=0
    def __call__(self):
        self.i+=.1
        return self.i


def with_scapy():
    return patch.dict(sys.modules,{'scapy':types.ModuleType('scapy'),
                     'scapy.compat':types.SimpleNamespace(raw=fake_raw)})


def fake_observer(sul,*,timeout_seconds):
    assert len(sul.driver.sent)==1
    return {'outcome':'peer_pairing_failed_observed','timeout_seconds':timeout_seconds}


class TestConfirmContinuation(unittest.TestCase):
    def test_peer_confirm_then_one_reference_random_and_stop(self):
        sul=FakeSUL()
        frames=iter([b'wrong',b'noise',b'correct'])
        decoded={'wrong':FakeFrame(['SM_Confirm'],access=999),
                 'noise':FakeFrame(['LL_LENGTH_RSP']),
                 'correct':FakeFrame(['SM_Confirm'],value=b'P'*16)}
        with with_scapy():
            obs=mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,
                receive=lambda:next(frames,None),decode=lambda x:decoded[x.decode()],
                clock=Time(),observe=fake_observer)
        self.assertEqual(obs['outcome'],'peer_pairing_failed_observed')
        self.assertTrue(obs['reference_random_driver_send_returned'])
        self.assertEqual(obs['reference_random_transmission'],'attempted')
        self.assertEqual(obs['reference_random_sha256'],hashlib.sha256(b'B'*16).hexdigest())
        self.assertEqual(obs['raw_frames_during_confirm_wait'],3)
        self.assertEqual(obs['active_link_frames_during_confirm_wait'],2)
        self.assertEqual(sul.get_packet_calls,['pairing_random_pkt'])
        self.assertEqual(len(sul.driver.sent),1)
        self.assertEqual(sul.packet_construction.sm.mrnd,b'B'*16)
        self.assertEqual(sul.packet_construction.sm.peer_confirm,b'P'*16)
        self.assertFalse(obs['further_smp_suffix_sent'])
        self.assertEqual(obs['spec_validation'],'not_evaluated')

    def test_missing_peer_confirm_prevents_any_random(self):
        sul=FakeSUL()
        obs=mod.continue_confirm_with_reference_random(sul,timeout_seconds=.3,
            receive=lambda:None,decode=lambda x:x,clock=Time(),observe=fake_observer)
        self.assertEqual(obs['outcome'],'peer_confirm_not_observed')
        self.assertFalse(obs['reference_random_driver_send_returned'])
        self.assertEqual(sul.driver.sent,[])
        self.assertEqual(sul.get_packet_calls,[])

    def test_peer_failure_prevents_random(self):
        sul=FakeSUL()
        obs=mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,
            receive=lambda:b'x',decode=lambda _:FakeFrame(['SM_Failed']),clock=Time())
        self.assertEqual(obs['outcome'],'peer_pairing_failed_before_random')
        self.assertEqual(sul.driver.sent,[])

    def test_peer_disconnection_prevents_random(self):
        sul=FakeSUL()
        obs=mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,
            receive=lambda:b'x',decode=lambda _:FakeFrame(['LL_TERMINATE_IND']),clock=Time())
        self.assertEqual(obs['outcome'],'link_terminated_before_random')
        self.assertEqual(sul.driver.sent,[])

    def test_incorrect_constructed_random_refused(self):
        sul=FakeSUL(packet_random=b'X'*16)
        with with_scapy():
            obs=mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,
                receive=lambda:b'x',decode=lambda _:FakeFrame(['SM_Confirm']),
                clock=Time())
        self.assertEqual(obs['outcome'],'random_differs_from_original_no_transmission')
        self.assertEqual(sul.driver.sent,[])
        self.assertEqual(sul.packet_construction.sm.mrnd,b'B'*16)

    def test_no_fallback_when_crypto_encrypted_or_random_missing(self):
        sul=FakeSUL()
        sul.packet_construction.encrypted=True
        with self.assertRaises(RuntimeError):
            mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,decode=lambda x:x, receive=lambda:None)
        sul.packet_construction.encrypted=False
        sul.packet_construction.sm.mrnd=b'bad'
        with self.assertRaises(RuntimeError):
            mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,decode=lambda x:x, receive=lambda:None)
        self.assertEqual(sul.driver.sent,[])

    def test_partial_evidence_survives_failure_after_random_driver_send(self):
        sul=FakeSUL()
        def broken_observation(sul,*,timeout_seconds):
            self.assertEqual(len(sul.driver.sent),1)
            raise OSError('offline receiver failed')
        with with_scapy(),self.assertRaises(OSError):
            mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,
                receive=lambda:b'x',decode=lambda _:FakeFrame(['SM_Confirm']),
                clock=Time(),observe=broken_observation)
        evidence=sul.stage335_confirm_followup_evidence
        self.assertEqual(evidence['reference_random_transmission'],'attempted')
        self.assertTrue(evidence['reference_random_driver_send_returned'])
        self.assertEqual(len(sul.driver.sent),1)

    def test_partial_evidence_distinguishes_failed_driver_call(self):
        sul=FakeSUL()
        def broken_send(packet):raise OSError('simulated driver failure')
        sul.driver.send=broken_send
        with with_scapy(),self.assertRaises(OSError):
            mod.continue_confirm_with_reference_random(sul,timeout_seconds=1,
                receive=lambda:b'x',decode=lambda _:FakeFrame(['SM_Confirm']),
                clock=Time())
        evidence=sul.stage335_confirm_followup_evidence
        self.assertEqual(evidence['reference_random_transmission'],'attempted')
        self.assertFalse(evidence['reference_random_driver_send_returned'])

    def test_reject_invalid_timeout(self):
        sul=FakeSUL()
        for invalid in (-1,0,121):
            with self.subTest(t=invalid),self.assertRaises(ValueError):
                mod.continue_confirm_with_reference_random(sul,timeout_seconds=invalid)
        self.assertEqual(sul.driver.sent,[])

    def test_runner_rejects_followup_on_non_confirm_target_before_BLE(self):
        with self.assertRaises(SystemExit) as context:
            runner.main(['--plan','--plan-dir','/nonexistent','--target','random',
                         '--round','1','--seed-index','85',
                         '--confirm-followup-random'])
        self.assertEqual(context.exception.code,2)


if __name__=='__main__':unittest.main()
