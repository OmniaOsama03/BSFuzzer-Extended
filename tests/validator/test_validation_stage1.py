"""Offline tests: never open hardware, load FAISS pickle, or call an LLM."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'srcs'))
from BSFuzz.srcs.Bug_Verification import Validation as v

spec = importlib.util.spec_from_file_location('stage1_runner', ROOT / 'scripts' / 'run_trace_validation.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class FakeAgent:
    def __init__(self, reply):
        self.reply = reply
        self.count = 0
    def invoke(self, data):
        self.count += 1
        assert set(data) == {'input'}
        return {'output': self.reply}


class StageOneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.records = [
            {'mutation': 'pairing_request_pkt,SM_Hdr,sm_command,0e',
             'fuzz_result': 'The 1 packet name: SM_Security_Request',
             'base_path': '(pairing_request_pkt)', 'outputs': '(security_request_pkt)'},
            {'mutation': 'll_length_req_pkt', 'fuzz_result': None,
             'base_path': '(ll_version_ind_pkt)', 'outputs': '(ll_reject_ind_pkt)'},
            {'mutation': 'unknown,legacy', 'fuzz_result': None},
        ]
        self.source = self.d / 'input.jsonl'
        self.source.write_text(''.join(json.dumps(x)+'\n' for x in self.records))
        self.field = self.d / 'field.json'
        self.state = self.d / 'state.json'
        self.field.write_text(json.dumps({'info_str': {'layer_name':'SM_Hdr','field_name':'sm_command'},
                                          'ProtocolComplianceCheck': {'is_valid':'example'},
                                          'ExpectedDeviceBehavior': {'note':'example'}}))
        self.state.write_text(json.dumps({'Input':{'PacketContext':{'PacketType':'ll_length_req_pkt'}},
                                          'PreviousStateAnalysis': {'pre':'example'},
                                          'ExpectedBehavior': {'expected':'example',
                                                               'StateInvalidResponse': {'when':'invalid'}}}))

    def args(self, *extra):
        base = ['--input', str(self.source), '--out-dir', str(self.d/'results'),
                '--mode', 'llm', '--field-rules', str(self.field), '--state-rules', str(self.state),
                '--limit', '3', '--retrieval-k', '2', '--max-iterations', '2', '--live']
        return r.parser().parse_args(base + list(extra))

    def test_branch_classification_and_safe_no_guess(self):
        self.assertEqual([v.classify_record(x) for x in self.records],['field','state','unclassified'])
        self.assertEqual(v.classify_record({'mutation':'name','fuzz_result':'observed'}),'unclassified')

    def test_json_answer_parser(self):
        self.assertEqual(v.extract_json_answer('Final Answer: {"Judgment":"Correct"}'),
                         {'Judgment':'Correct'})
        self.assertEqual(v.extract_json_answer('```json\n{"Conclusion":"yes"}\n```'),
                         {'Conclusion':'yes'})
        self.assertIsNone(v.extract_json_answer('Agent stopped due to iteration limit'))
        self.assertIsNone(v.extract_json_answer('{"Judgment":"Correct"} garbage'))

    def test_rule_lookup_legacy_file_format(self):
        f, missing = v.get_reference_rule(self.records[0], 'field', str(self.field), str(self.state))
        self.assertFalse(missing)
        self.assertIn('example',f['SPECIFICATION_SECTION'])
        s, missing = v.get_reference_rule(self.records[1], 'state', str(self.field), str(self.state))
        self.assertFalse(missing)
        self.assertIn('example',s['Precondition'])

    def test_original_string_info_str_and_concatenated_json(self):
        old_form = self.d / 'old_field.json'
        old_form.write_text(json.dumps({
            'info_str': 'layer_name: SM_Hdr, field_name: sm_command, semantic: contains, punctuation',
            'ProtocolComplianceCheck': {'rule': 'test'},
            'ExpectedDeviceBehavior': {'expected': 'test'}
        }) + '\n' + json.dumps({
            'info_str': 'layer_name: BTLE_ADV, field_name: RxAdd, semantic: with {braces}',
            'ProtocolComplianceCheck': {'rule': 'other'},
            'ExpectedDeviceBehavior': {'expected': 'other'}
        }))
        refs, missing = v.get_reference_rule(self.records[0], 'field', str(old_form), str(self.state))
        self.assertFalse(missing)
        self.assertIn('test', refs['SPECIFICATION_SECTION'])

    def test_one_field_and_state_without_forcing_verdict(self):
        fake_field = FakeAgent('Final Answer: {"Judgment":"Incorrect","Explanation":"recorded"}')
        fake_state = FakeAgent('Final Answer: {"Conclusion":"state invalid","Analysis":"recorded"}')
        with patch.object(v,'get_model',side_effect=lambda name: name),\
             patch.object(v,'create_agent',side_effect=lambda model,**kw:
                          fake_field if model=='field' else fake_state),\
             patch.object(v,'build_field_prompt',return_value='FIELD PROMPT'),\
             patch.object(v,'build_state_prompt',return_value='STATE PROMPT'):
            cache = {}
            results = [v.evaluate_one(row,i,field_rules=str(self.field),state_rules=str(self.state),
                        k_value=2,max_iterations=2,max_execution_time=20,agent_cache=cache,
                        source_id='input.jsonl') for i,row in enumerate(self.records[:2],1)]
        self.assertEqual([x['status'] for x in results], ['parsed','parsed'])
        self.assertEqual([x['raw_judgment'] for x in results], ['Incorrect','state invalid'])
        self.assertEqual([x['verdict'] for x in results],[None,None])
        self.assertEqual([fake_field.count,fake_state.count],[1,1])
        self.assertEqual(results[0]['prompt'],'FIELD PROMPT')
        self.assertEqual(results[1]['prompt'],'STATE PROMPT')
        self.assertEqual(set(cache),{'field','state'})

    def test_missing_rule_prevents_spurious_api_call(self):
        row=dict(self.records[0]); row['mutation']='pairing_request_pkt,SM_Hdr,does_not_exist,01'
        with patch.object(v,'get_model',side_effect=AssertionError('model must not load')):
            o=v.evaluate_one(row,1,field_rules=str(self.field),state_rules=str(self.state),
                k_value=2,max_iterations=2,max_execution_time=5,agent_cache={},source_id='x')
        self.assertEqual(o['status'],'missing_reference_rule')
        self.assertIsNone(o['verdict'])

    def test_no_silent_live_execution(self):
        args=self.args()
        args.live=False
        with self.assertRaisesRegex(ValueError,'--live'):
            r.run(args)
        self.assertFalse((self.d/'results').exists())

    def test_dry_run_never_initializes_model_or_files(self):
        args=self.args('--dry-run')
        with patch.object(v,'get_model',side_effect=AssertionError('no live call')):
            self.assertIsNone(r.run(args))
        self.assertFalse((self.d/'results').exists())

    def test_reject_output_inside_repository(self):
        args=self.args()
        args.out_dir=ROOT/'result'/'validation'
        with self.assertRaisesRegex(ValueError,'outside the Git'):
            r.check_args(args)

    def test_exact_same_selected_records_for_both(self):
        args=self.args()
        args.mode='both'
        args.allow_unapproved_diagnostic=True
        args.oracle_rules=self.d/'approved'; args.oracle_rules.mkdir()
        fake_calls=[]
        def fake_oracle(argv):
            fake_calls.append(argv)
            inp=Path(argv[argv.index('--semfuzz')+1])
            self.assertEqual(len(inp.read_text().splitlines()),3)
            dest=Path(argv[argv.index('--out')+1]); dest.write_text('oracle_result\n')
            return 0
        def fake_llm(record,line_no,**kw):
            return {'test_id':f'input.jsonl:{line_no}','status':'parsed','verdict':None}
        out=r.run(args,llm_evaluator=fake_llm,oracle_main=fake_oracle)
        self.assertEqual(len(fake_calls),1)
        self.assertEqual(len((out/'selected_traces.jsonl').read_text().splitlines()),3)
        self.assertEqual(len((out/'llm_verdicts.jsonl').read_text().splitlines()),3)
        maps=[json.loads(x) for x in (out/'source_line_map.jsonl').read_text().splitlines()]
        self.assertEqual([x['source_line'] for x in maps],[1,2,3])
        m=json.loads((out/'validation_manifest.json').read_text())
        self.assertEqual(m['mode'],'both')
        self.assertEqual(m['status'],'completed')
        self.assertEqual(m['selected_count'],3)
        self.assertEqual(m['fairness_of_validator_evidence'],
                         'not_established; audit before accuracy evaluation')
        self.assertNotIn('API_KEY',(out/'validation_manifest.json').read_text())

    def test_failed_one_record_does_not_retry_or_skip_next(self):
        args=self.args()
        calls=[]
        def fail_first(row,i,**kw):
            calls.append(i)
            if i==1:
                raise RuntimeError('intentional test error')
            return {'status':'parsed','test_id':f'input.jsonl:{i}'}
        out=r.run(args,llm_evaluator=fail_first)
        self.assertEqual(calls,[1,2,3])
        x=[json.loads(line) for line in (out/'llm_verdicts.jsonl').read_text().splitlines()]
        self.assertEqual([y['status'] for y in x],['error','parsed','parsed'])

    def test_mode_none_makes_no_model_or_oracle_calls(self):
        args=self.args()
        args.mode='none';args.live=False
        with patch.object(v,'get_model',side_effect=AssertionError('unexpected model call')):
            out=r.run(args)
        self.assertFalse((out/'llm_verdicts.jsonl').exists())
        self.assertFalse((out/'oracle_verdicts.jsonl').exists())

    def test_existing_directory_rejected_without_overwrite(self):
        args=self.args();args.out_dir.mkdir()
        with self.assertRaises(FileExistsError):
            r.run(args)


if __name__ == '__main__':
    unittest.main()
