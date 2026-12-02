"""Stage 3.3.3 single mutation: deterministic offline safety tests; never RF."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'scripts'), str(ROOT / 'libs'), str(ROOT / 'libs' / 'boofuzz')]
from BSFuzz.srcs.Send_Packet import passkey_mutation_probe as p
import plan_stage33_mutations as planner

SPEC = importlib.util.spec_from_file_location('stage333_runner', ROOT / 'scripts/run_stage333_one_mutation.py')
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class FakeLayer:
    def __init__(self, parent=None, kind='SM_Random', value=b'\x42'*16):
        self.parent, self.kind, self.value = parent, kind, value

    def getfieldval(self, name):
        if name not in ('random', 'dhkey_check'):
            raise ValueError('unsupported')
        return self.value

    def setfieldval(self, name, value):
        self.value = value


class FakeHdr:
    def __init__(self, inner, command):
        self.inner, self.command = inner, command


class FakePacket:
    def __init__(self, target='random'):
        self.target = target
        self.layer = FakeLayer(kind='SM_Random' if target == 'random' else 'SM_DHKey_Check')
        self.hdr = FakeHdr(self.layer, b'\x04' if target == 'random' else b'\x0d')

    def haslayer(self, name):
        return name in ('SM_Hdr', 'SM_Random' if self.target == 'random' else 'SM_DHKey_Check')

    def getlayer(self, name):
        return self.hdr if name == 'SM_Hdr' else self.layer


def fake_raw(obj):
    if isinstance(obj, FakeHdr):
        return obj.command + obj.inner.value
    if isinstance(obj, FakePacket):
        return b'BLTEXX' + fake_raw(obj.hdr) + b'CRC'
    raise ValueError('unexpected raw object')


class FakeDriver:
    def __init__(self, incoming=()):
        self.incoming = list(incoming)
        self.sent = []

    def send(self, pkt):
        self.sent.append(pkt)

    def raw_receive(self):
        if self.incoming:
            return self.incoming.pop(0)
        return None


class FakeFrame:
    def __init__(self, layers, access_addr=0x123, reason=4):
        self.access_addr = access_addr
        self.layers = set(layers)
        self.reason = reason

    def haslayer(self, layer):
        return layer in self.layers

    def getlayer(self, layer):
        assert layer == 'SM_Failed'
        return self

    def getfieldval(self, name):
        assert name == 'reason'
        return self.reason


class FakeSUL:
    def __init__(self, target='random', incoming=()):
        self.passkey_entry = True
        self.iat = 1
        self.return_handle_layer = ['ll_pkts', 'smp_pkts']
        self.driver = FakeDriver(incoming)
        self.packet_construction = types.SimpleNamespace(
            access_address=0x123, encrypted=False,
            ll_enc=types.SimpleNamespace(ll_encryption=False),
            sm=types.SimpleNamespace(peer_confirm=b'\xee'*16,
                                     dhkey_check=b'\xaa'*16, mackey=b'\xcc'*16,
                                     passkey_round=20, peer_confirm_ok=[True]*20))
        self.target = target
        self.passkey_progress = {'verified_rounds': 0}
        self.passkey_reference_rx_stats = []
        self.packets_constructed = []

    def get_packet(self, name):
        self.packets_constructed.append(name)
        assert name == p.TARGETS[self.target][0]
        return FakePacket(self.target)


def fake_scapy():
    scapy = types.ModuleType('scapy')
    compat = types.ModuleType('scapy.compat')
    compat.raw = fake_raw
    return patch.dict(sys.modules, {'scapy': scapy, 'scapy.compat': compat})


def fake_replay(sul, prefix, canonical):
    if list(prefix) != list(canonical[:len(prefix)]):
        raise AssertionError('noncanonical')
    rounds = prefix.count('smp_pairing_random_pkt')
    sul.passkey_progress['verified_rounds'] = rounds
    sul.packet_construction.sm.passkey_round = rounds
    sul.packet_construction.sm.peer_confirm_ok = [True]*rounds
    sul.passkey_reference_rx_stats = [{'step': 'mock_unmutated_prefix', 'outcome': 'expected_received'}]


class Stage333Tests(unittest.TestCase):
    def test_exact_canonical_injection_positions_all_rounds(self):
        for n in range(1, 21):
            pt = p.select_injection_point('random', n)
            self.assertEqual(pt.prefix, tuple(p.STAGE31_PREFIX[:pt.token_index]))
            self.assertEqual(pt.prefix.count('smp_pairing_random_pkt'), n-1)
            self.assertEqual(pt.prefix[-1], 'smp_pairing_confirm_pkt')
            self.assertEqual(p.STAGE31_PREFIX[pt.token_index], 'smp_pairing_random_pkt')
        dh = p.select_injection_point('dhkey_check', None)
        self.assertEqual(dh.prefix.count('smp_pairing_random_pkt'), 20)
        self.assertEqual(len(dh.prefix), 45)

    def test_refuse_ambiguous_or_bad_positions(self):
        for target, round_ in [('random',0),('random',21),('random',None),('random',True),
                               ('dhkey_check',1),('dhkey_check',20),('confirm',1)]:
            with self.assertRaises(ValueError):
                p.select_injection_point(target, round_)

    def test_exact_original_seed_and_xml_width_without_fallback(self):
        good = ['pairing_random_pkt', 'SM_Random','random','00'*16]
        self.assertEqual(p.validate_original_seed(good, target='random',xml_width='128'),bytes(16))
        for seed, width in [
            (good, 'Packet not found: SM_Random'),
            (good, '127'),
            (good, '130'),
            (good, 'Field random not found in packet SM_Random'),
            (['pairing_random_pkt','SM_Random','random','00'*17], '128'),
            (['pairing_random_pkt','SM_Random','random','xx'], '128'),
            (['pairing_confirm_pkt','SM_Confirm','confirm','00'*16], '128')]:
            with self.assertRaises(p.MutationProbeError):
                p.validate_original_seed(seed,target='random',xml_width=width)

    def test_mutation_changes_only_specified_smp_field_and_no_crypto_state(self):
        for target in ('random','dhkey_check'):
            sul = FakeSUL(target=target)
            sm = sul.packet_construction.sm
            before = (sm.dhkey_check, sm.peer_confirm)
            with fake_scapy():
                pkt, evidence = p.prepare_mutated_packet(sul,target=target,seed_bytes=b'\x55'*16)
            field = 'random' if target == 'random' else 'dhkey_check'
            self.assertEqual(pkt.layer.getfieldval(field),b'\x55'*16)
            self.assertEqual((sm.dhkey_check,sm.peer_confirm),before)
            self.assertTrue(evidence['smp_payload_exact_seed_verified'])
            self.assertTrue(evidence['mutated_field_only_within_smp_verified'])
            self.assertEqual(len(sul.packets_constructed),1)

    def test_packet_construction_refuses_identical_mutation(self):
        sul = FakeSUL()
        with fake_scapy(), self.assertRaisesRegex(p.MutationProbeError,'mutation_equals_original'):
            p.prepare_mutated_packet(sul,target='random',seed_bytes=b'\x42'*16)
        self.assertEqual(len(sul.driver.sent),0)

    def test_packet_construction_refuses_encrypted_state(self):
        sul = FakeSUL()
        sul.packet_construction.encrypted = True
        with fake_scapy(), self.assertRaisesRegex(p.MutationProbeError,'only_unencrypted'):
            p.prepare_mutated_packet(sul,target='random',seed_bytes=b'\x33'*16)
        self.assertFalse(sul.driver.sent)

    def test_send_once_only_after_verified_unmutated_prefix(self):
        sul = FakeSUL()
        pt = p.select_injection_point('random',15)
        observed = []
        def observer(s, timeout_seconds):
            observed.append((len(s.driver.sent), timeout_seconds))
            return {'outcome': 'peer_pairing_failed_observed'}
        with fake_scapy(), patch.object(p,'replay_passkey_prefix',fake_replay):
            result = p.execute_one_mutation(sul,point=pt,seed_bytes=b'\x11'*16,
                     stage_timeout=5,observation_timeout=6,observer=observer)
        self.assertEqual(result['status'],'observation_recorded')
        self.assertEqual(result['mutation_transmission'],'attempted')
        self.assertIs(result['driver_send_returned'],True)
        self.assertEqual(result['prefix_verified_rounds'],14)
        self.assertEqual(result['device_observation'],'peer_pairing_failed_observed')
        self.assertEqual(len(sul.driver.sent),1)
        self.assertEqual(observed,[(1,6)])
        self.assertEqual(sul.packets_constructed,['pairing_random_pkt'])
        self.assertEqual(result['continuation'],'none_after_mutation')
        self.assertEqual(result['spec_validation'],'not_evaluated')
        self.assertEqual(result['fault_classification'],'not_assessed')
        self.assertFalse(hasattr(sul,'passkey_response_timeout_seconds'))
        self.assertFalse(sul.passkey_strict_receive)

    def test_dhkey_after_20_verified_rounds_one_send(self):
        sul = FakeSUL(target='dhkey_check')
        pt = p.select_injection_point('dhkey_check',None)
        with fake_scapy(), patch.object(p,'replay_passkey_prefix',fake_replay):
            result = p.execute_one_mutation(sul,point=pt,seed_bytes=b'\xff'*16,
                     stage_timeout=5,observation_timeout=5,
                     observer=lambda s,timeout_seconds:{'outcome':'no_matching_link_response_observed'})
        self.assertEqual(result['prefix_verified_rounds'],20)
        self.assertEqual(result['status'],'observation_recorded')
        self.assertEqual(len(sul.driver.sent),1)

    def test_prerequisite_failure_blocks_all_mutation_tx(self):
        sul = FakeSUL()
        pt = p.select_injection_point('random',20)
        from BSFuzz.srcs.Send_Packet.passkey_prefix import PasskeySetupError
        with patch.object(p,'replay_passkey_prefix',side_effect=PasskeySetupError('peer_confirm_invalid','random',2)):
            result = p.execute_one_mutation(sul,point=pt,seed_bytes=bytes(16),
                 stage_timeout=8, observation_timeout=8)
        self.assertEqual(result['status'],'not_completed')
        self.assertEqual(result['mutation_transmission'],'not_attempted')
        self.assertEqual(result['error_reason'],'peer_confirm_invalid')
        self.assertEqual(len(sul.driver.sent),0)

    def test_missing_rx_handlers_rejected_before_connect(self):
        sul = FakeSUL()
        sul.return_handle_layer=['ll_pkts']
        with self.assertRaisesRegex(p.MutationProbeError,'ll_smp_rx_handlers_required'):
            p.execute_one_mutation(sul,point=p.select_injection_point('random',1),
                seed_bytes=bytes(16),stage_timeout=5,observation_timeout=5)
        self.assertFalse(sul.driver.sent)

    def test_unexpected_prefix_round_progress_refuses_mutation(self):
        sul = FakeSUL()
        def incorrect(sul, prefix, canonical):
            sul.passkey_progress['verified_rounds'] = 19
        with patch.object(p,'replay_passkey_prefix',incorrect):
            result = p.execute_one_mutation(sul,point=p.select_injection_point('random',1),
                seed_bytes=bytes(16),stage_timeout=5,observation_timeout=5)
        self.assertEqual(result['error_reason'],'prerequisite_round_count_mismatch')
        self.assertEqual(len(sul.driver.sent),0)

    def test_driver_exception_not_mistaken_for_completed_tx(self):
        sul=FakeSUL()
        def bad_send(pkt):
            raise RuntimeError('transport_failed')
        sul.driver.send=bad_send
        with fake_scapy(), patch.object(p,'replay_passkey_prefix',fake_replay):
            result=p.execute_one_mutation(sul,point=p.select_injection_point('random',1),
                 seed_bytes=b'\x22'*16,stage_timeout=5,observation_timeout=5)
        self.assertEqual(result['status'],'not_completed')
        self.assertIs(result['driver_send_returned'],False)
        self.assertEqual(result['mutation_transmission'],'attempted')
        self.assertEqual(result['error_reason'],'RuntimeError')
        self.assertEqual(result['spec_validation'],'not_evaluated')

    def test_observer_ignores_unrelated_link_and_records_peer_failure(self):
        frames=[FakeFrame(['SM_Failed'],access_addr=999),FakeFrame(['LL_LENGTH_RSP']),
                FakeFrame(['SM_Failed'],reason=4)]
        sul=FakeSUL(incoming=frames)
        tick=[0.0]
        def clock():
            tick[0]+=0.01
            return tick[0]
        result=p.observe_after_one_send(sul,timeout_seconds=1,monotonic=clock,decode=lambda d:d)
        self.assertEqual(result['outcome'],'peer_pairing_failed_observed')
        self.assertEqual(result['protocol_events'][0]['smp_failure_code'],4)
        self.assertEqual(result['layer_counts']['different_access_address'],1)
        self.assertEqual(result['raw_frames_received'],3)

    def test_no_rx_is_observation_not_a_vulnerability(self):
        sul=FakeSUL()
        tick=[0.0]
        def clock():
            tick[0]+=0.01
            return tick[0]
        result=p.observe_after_one_send(sul,timeout_seconds=.05,monotonic=clock,decode=lambda d:d)
        self.assertEqual(result['outcome'],'no_matching_link_response_observed')
        self.assertEqual(result['fault_classification'],'not_assessed')
        self.assertEqual(result['air_delivery'],'not_proven')

    def test_real_scapy_packet_serializer_if_available(self):
        # Ubuntu dependency stack: actual BLE packet layers, NOT mocked Scapy.
        # Locally reconstructed source may lack crcmod; skip rather than claim
        # the real serialization has been tested without that dependency.
        try:
            from scapy.layers.bluetooth4LE import BTLE, BTLE_DATA
            from scapy.layers.bluetooth import L2CAP_Hdr, SM_Hdr, SM_Random
            from scapy.compat import raw
        except (ImportError, ModuleNotFoundError) as exc:
            self.skipTest('Real Scapy not available in this environment: ' + str(exc))
        packet = (BTLE(access_addr=0x8e89bed6) / BTLE_DATA() /
                  L2CAP_Hdr() / SM_Hdr() / SM_Random(random=b'\x42'*16))
        class PacketSUL:
            pass
        sul=PacketSUL()
        sul.packet_construction=types.SimpleNamespace(
            encrypted=False,ll_enc=types.SimpleNamespace(ll_encryption=False))
        sul.get_packet=lambda name: packet
        mutated,evidence=p.prepare_mutated_packet(sul,target='random',seed_bytes=b'\x55'*16)
        self.assertEqual(raw(mutated.getlayer('SM_Hdr'))[1:],b'\x55'*16)
        self.assertTrue(evidence['mutated_field_only_within_smp_verified'])

    def test_existing_planner_row_selected_without_rewriting_seed(self):
        with tempfile.TemporaryDirectory() as temp:
            plan=planner.run(out=Path(temp)/'plan')
            for target, round_, seed in [('random',1,85),('random',20,85),('dhkey_check',None,85)]:
                pt, original, row, source, info=runner.checked_plan(
                    plan_dir=plan,target=target,round_number=round_,seed_index=seed)
                self.assertEqual(row['step_index_0_based'],pt.token_index)
                self.assertEqual(original[3],'00'*16)
                self.assertIs(row['execution_authorized'],False)
                self.assertTrue(source.is_file())

    def test_default_metadata_is_blocked_and_not_silently_repaired(self):
        # This test targets the ORIGINAL configured XML, regardless of which
        # explicit XML the developer selected for live hardware probes.
        # Only the local test's environment is changed; the caller's
        # BSFUZZ_XML_PATH/BSFUZZ_XML_SHA256 values are restored afterward.
        with patch.dict(os.environ):
            os.environ.pop('BSFUZZ_XML_PATH', None)
            os.environ.pop('BSFUZZ_XML_SHA256', None)
            width, selected = runner.get_width_and_selection('random')
        self.assertTrue(str(width).startswith('Packet not found:'))
        self.assertEqual(selected.source,'original_config')
        with self.assertRaises(p.MutationProbeError):
            p.validate_original_seed(['pairing_random_pkt','SM_Random','random','00'*16],
                                     target='random',xml_width=width)

    def test_code_safety_no_semfuzz_or_baseline_edits(self):
        source=(ROOT/'scripts/run_stage333_one_mutation.py').read_text()
        core=(ROOT/'srcs/Send_Packet/passkey_mutation_probe.py').read_text()
        for forbidden in ('Fuzz_Session.fuzz =', 'ModelConfig.get_llm =',
                          'self.post()', 'sul.post()', 'packet_send_received_fuzz('):
            self.assertNotIn(forbidden,source+core)
        self.assertIn('replay_passkey_prefix(sul, point.prefix, STAGE31_PREFIX)',core)
        self.assertIn("'after_mutation': 'observe_only_no_state_machine_updates_no_suffix'",source)


if __name__ == '__main__':
    unittest.main()
