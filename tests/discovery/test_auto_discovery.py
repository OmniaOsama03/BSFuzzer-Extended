"""Stage 2 BLE discovery tests. No radio or API keys required."""
import importlib.util
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from srcs.Send_Packet.AutoDiscovery import parse_ad_data, _scan_address, discover_target

def tlv(ad_type, value):
    return bytes([len(value) + 1, ad_type]) + value

class TestAdParser(unittest.TestCase):
    def test_complete_name_and_heart_rate_uuid(self):
        fields = tlv(0x01, b'\x06') + tlv(0x03, b'\x0d\x18') + tlv(0x09, b'ESP_BLE_SECURITY')
        self.assertEqual(parse_ad_data(fields), ('ESP_BLE_SECURITY', {0x180D}))

    def test_name_in_scan_response(self):
        self.assertEqual(parse_ad_data(tlv(0x09, b'ESP_BLE_SECURITY')),
                         ('ESP_BLE_SECURITY', set()))

    def test_malformed_tail_does_not_crash(self):
        self.assertEqual(parse_ad_data(tlv(0x02, b'\x0d\x18\x0f\x18')+b'\x09\x09bad'),
                         (None, {0x180D, 0x180F}))

    def test_empty_and_shortened_name(self):
        self.assertEqual(parse_ad_data(b'\x00'), (None, set()))
        self.assertEqual(parse_ad_data(tlv(0x08,b'ESP_BLE')), ('ESP_BLE',set()))

    def test_random_scan_address_has_static_random_top_bits(self):
        addr=_scan_address(1)
        self.assertEqual(len(addr.split(':')),6)
        self.assertEqual(int(addr.split(':')[0],16)&0xc0,0xc0)
        with self.assertRaises(ValueError):_scan_address(0)

class TestRadioDiscovery(unittest.TestCase):
    def setUp(self):
        self.saved_modules = dict(sys.modules)
        class AdvHeader:
            def __init__(self, rat):self.TxAdd=rat
        class AdvInd:pass
        class AdvScanInd:pass
        class ScanRsp:pass
        class Adv:pass
        class Layer:
            def __init__(self, addr, data):self.AdvA=addr;self.data=data
        class Packet:
            def __init__(self, cls, addr, data, rat):
                self.fields={cls:Layer(addr,data),Adv:AdvHeader(rat)}
            def haslayer(self,cls):return cls in self.fields
            def __getitem__(self,cls):return self.fields[cls]
        self.AdvInd=AdvInd;self.ScanRsp=ScanRsp
        self.Packet=Packet
        self.packets={}
        class BLE_ADV:
            def __init__(self,addr,master,iat,rat):self.addr=addr;self.rat=rat
            def SCAN_REQ(self):return ('SCAN_REQ',self.addr,self.rat)
        scapy=types.ModuleType('scapy');scapy.__path__=[]
        compat=types.ModuleType('scapy.compat');compat.raw=lambda obj:b'\x00'*6+obj.data
        layers=types.ModuleType('scapy.layers');layers.__path__=[]
        ble4=types.ModuleType('scapy.layers.bluetooth4LE')
        ble4.BTLE=lambda b:self.packets[b]
        ble4.BTLE_ADV=Adv;ble4.BTLE_ADV_IND=AdvInd
        ble4.BTLE_ADV_SCAN_IND=AdvScanInd;ble4.BTLE_SCAN_RSP=ScanRsp
        bleadv=types.ModuleType('BSFuzz.srcs.Send_Packet.BLE_ADV');bleadv.BLE_ADV=BLE_ADV
        for name,mod in [('scapy',scapy),('scapy.compat',compat),('scapy.layers',layers),
                         ('scapy.layers.bluetooth4LE',ble4),('BSFuzz.srcs.Send_Packet.BLE_ADV',bleadv)]:
            sys.modules[name]=mod
    def tearDown(self):
        sys.modules.clear();sys.modules.update(self.saved_modules)
    class Driver:
        def __init__(self,payloads):self.payloads=payloads[:];self.sends=[]
        def raw_receive(self):return self.payloads.pop(0) if self.payloads else None
        def send(self,pkt,print_tx=False):self.sends.append(pkt)
    def test_rotated_address_found_in_scan_response(self):
        addr='6b:91:2a:31:99:21'
        self.packets[b'first']=self.Packet(self.AdvInd,addr,tlv(0x03,b'\x0d\x18'),1)
        self.packets[b'second']=self.Packet(self.ScanRsp,addr,tlv(0x09,b'ESP_BLE_SECURITY'),1)
        d=self.Driver([b'first',b'second'])
        got=discover_target(d,'ESP_BLE_SECURITY','76:11:b6:3e:4f:df',1,timeout=1)
        self.assertEqual(got,(addr,1))
        self.assertEqual(d.sends,[('SCAN_REQ','76:11:b6:3e:4f:df',1),('SCAN_REQ',addr,1)])
    def test_does_not_confuse_other_device_name(self):
        addr='cc:aa:aa:aa:aa:aa'
        self.packets[b'wrong']=self.Packet(self.ScanRsp,addr,tlv(0x09,b'OTHER_DEVICE'),1)
        d=self.Driver([b'wrong'])
        with self.assertRaises(TimeoutError):
            discover_target(d,'ESP_BLE_SECURITY','76:11:b6:3e:4f:df',1,timeout=0.01)
    def test_name_required(self):
        d=self.Driver([])
        with self.assertRaisesRegex(ValueError,'cannot be empty'):
            discover_target(d,'','76:11:b6:3e:4f:df',1,timeout=0.01)

if __name__=='__main__':unittest.main()
