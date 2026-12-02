"""Execute the actual Fuzz_Session class against a fake SUL, no dependencies.

AST extraction avoids instantiating Bluetooth drivers and LLMs in offline tests;
we execute the UNMODIFIED class methods from the installed SemFuzz.py itself.
"""
import ast
import importlib.util
import json
import logging
from pathlib import Path
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


def _read_module(name, path):
    import sys
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


m = _read_module('mutation_execution_for_fuzz_ast', ROOT / 'srcs/Test_Seq_Generation/mutation_execution.py')
# Stage 3.1 introduced an exception handler in Fuzz_Session.fuzz().
# This AST test deliberately compiles only the class, without module imports.
# Supply the real exception class to the synthetic namespace.
passkey = _read_module('passkey_prefix_for_fuzz_ast', ROOT / 'srcs/Send_Packet/passkey_prefix.py')


class DummyPacket:
    def __init__(self):
        self.set_values = []
    def getlayer(self, name):
        return self
    def setfieldval(self, name, value):
        self.set_values.append((name, value))


class FakeSUL:
    def __init__(self, fail_on_send=False):
        self.packets = []
        self.pre_count = 0
        self.post_count = 0
        self.sent = []
        self.fail_on_send = fail_on_send
    def pre(self):
        self.pre_count += 1
    def step(self, name):
        return f'response_to_{name}'
    def post(self):
        self.post_count += 1
    def get_packet(self, name):
        pkt = DummyPacket()
        self.packets.append((name, pkt))
        return pkt
    def packet_send_received_fuzz(self, pkt):
        self.sent.append(pkt)
        if self.fail_on_send:
            raise RuntimeError('simulated send failure')
        return 'Total response packets number: 1', 'SM_Security_Request'


def class_under_test(xml_widths):
    source_file = ROOT / 'srcs/Test_Seq_Generation/SemFuzz.py'
    tree = ast.parse(source_file.read_text(encoding='utf-8'))
    node = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Fuzz_Session')
    class XML:
        def __init__(self, path):
            self.path = path
        def get_field_bit_length(self, layer, field):
            return xml_widths.get((layer, field), f'Packet not found: {layer}')
    scope = {
        'Bluetooth_SUL': object,
        'PacketDescriptionGenerator': XML,
        'validate_field_mutation': m.validate_field_mutation,
        'append_execution_event': m.append_execution_event,
        'PasskeySetupError': passkey.PasskeySetupError,
        'logging': logging,
        'json': json,
        'time': time,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(source_file), 'exec'), scope)
    return scope['Fuzz_Session']


def setup_session(tmp, seeds, state, widths, *, resume=0, fail_on_send=False):
    fuzz_cls = class_under_test(widths)
    session = fuzz_cls.__new__(fuzz_cls)
    session.sul = FakeSUL(fail_on_send=fail_on_send)
    session.resume_from = resume
    session.base_path = ['smp_pairing_request_pkt']
    session.pairing_type = 'sc'
    session.semfuzz_xml_path = 'fake.xml'
    session.output_file_path = str(Path(tmp) / 'mutations.jsonl')
    session.field_semseed_file_path = str(Path(tmp) / 'seeds.json')
    session.state_semseed_file_path = str(Path(tmp) / 'states.json')
    session.block_packet = []
    Path(session.field_semseed_file_path).write_text(json.dumps({'pairing_request_pkt': seeds}))
    Path(session.state_semseed_file_path).write_text(json.dumps(state))
    return session


def events_of(session):
    p = Path(session.output_file_path + '.execution.jsonl')
    return [json.loads(v) for v in p.read_text().splitlines() if v]


class TestActualFuzzLoop(unittest.TestCase):
    def test_metadata_skip_does_not_kill_later_valid_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = ['pairing_request_pkt', 'SM_Pairing_Request', 'oob', '01']
            good = ['pairing_request_pkt', 'SM_Hdr', 'sm_command', '0e']
            session = setup_session(tmp, [bad, good], [], {('SM_Hdr', 'sm_command'): '8'})
            session.fuzz()
            ev = events_of(session)
            self.assertEqual([e['status'] for e in ev], ['skipped', 'executed'])
            self.assertEqual(ev[0]['reason'], 'xml_packet_missing')
            self.assertEqual(ev[0]['transmission'], 'not_attempted')
            self.assertEqual(len(session.sul.sent), 1)
            self.assertEqual(session.sul.packets[0][1].set_values, [('sm_command', b'\x0e')])
            legacy = [json.loads(line) for line in Path(session.output_file_path).read_text().splitlines()]
            self.assertEqual(len(legacy), 1)
            self.assertEqual(legacy[0]['log'], 2)
            self.assertEqual(legacy[0]['mutation'], ','.join(good))
            self.assertEqual(session.sul.pre_count, 1)
            self.assertEqual(session.sul.post_count, 1)

    def test_resume_exclusion_and_width_skip_are_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = ['pairing_request_pkt', 'SM_Hdr', 'sm_command', 'fe']
            second = ['pairing_request_pkt', 'SM_Hdr', 'sm_command', 'ff']
            session = setup_session(tmp, [first, second], [], {('SM_Hdr', 'sm_command'): '4'}, resume=2)
            session.fuzz()
            ev = events_of(session)
            self.assertEqual([e['status'] for e in ev], ['excluded_by_resume', 'skipped'])
            self.assertEqual(ev[1]['reason'], 'mutation_exceeds_xml_width')
            self.assertEqual(session.sul.sent, [])

    def test_transport_failure_is_logged_and_propagated(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed = ['pairing_request_pkt', 'SM_Hdr', 'sm_command', '01']
            session = setup_session(tmp, [seed], [], {('SM_Hdr', 'sm_command'): '8'}, fail_on_send=True)
            with self.assertRaisesRegex(RuntimeError, 'simulated send failure'):
                session.fuzz()
            ev = events_of(session)
            self.assertEqual(len(ev), 1)
            self.assertEqual(ev[0]['status'], 'failed')
            self.assertEqual(ev[0]['transmission'], 'attempted')
            self.assertFalse(Path(session.output_file_path).exists())

    def test_keyboard_interrupt_is_recorded_as_interruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed = ['pairing_request_pkt', 'SM_Hdr', 'sm_command', '01']
            session = setup_session(tmp, [seed], [], {('SM_Hdr', 'sm_command'): '8'})
            def interrupt(_pkt):
                raise KeyboardInterrupt()
            session.sul.packet_send_received_fuzz = interrupt
            with self.assertRaises(KeyboardInterrupt):
                session.fuzz()
            ev = events_of(session)
            self.assertEqual(ev[0]['status'], 'interrupted')
            self.assertEqual(ev[0]['transmission'], 'attempted')

    def test_state_results_keep_original_format_and_are_accounted(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = setup_session(tmp, [], [{'packet_name': 'll_connection_update_ind_pkt',
                                                'path': 'll_enc_req_pkt'}], {})
            session.fuzz()
            ev = events_of(session)
            self.assertEqual(len(ev), 1)
            self.assertEqual(ev[0]['branch'], 'state')
            self.assertEqual(ev[0]['status'], 'executed')
            legacy = json.loads(Path(session.output_file_path).read_text().strip())
            self.assertEqual(legacy['mutation'], 'll_connection_update_ind_pkt')
            self.assertIsNone(legacy['fuzz_result'])
            self.assertEqual(legacy['log'], 1)


if __name__ == '__main__':
    unittest.main()
