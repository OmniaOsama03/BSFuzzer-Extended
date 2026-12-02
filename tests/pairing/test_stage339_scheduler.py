"""Source/seed accounting, complete inventory, deterministic non-replacement scheduling."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts import stage339_experiment_planner as sched
from scripts.run_stage339_batches import inspect_schedule, Stage339BatchError

class TestStage339Scheduler(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name);self.plan=self.path/'plan';self.plan.mkdir()
        (self.plan/'summary.json').write_text('{}')
        self.fields=[{'readiness':'READY_STATIC','supported_target':'random',
                      'seed_index_1_based':i,'round_1_based':i%20+1} for i in range(1,5)]
        self.states=[{'state_seed_index_1_based':i,'readiness':('ELIGIBLE_FRESH_LINK_ONLY' if i<=2
                     else 'BLOCKED_NO_STATE_REINTERPRETATION'),
                      'original_tokens':['smp_pairing_random_pkt']} for i in range(1,351)]
        self.fields += [{'readiness':'BLOCKED','reason':'xml_field_missing'} for _ in range(4149-len(self.fields))]
        self.source={'total_original_state_seeds':350,'source_field_seed_sha256':'a'}
        self.patch=patch.object(sched,'inventory',return_value=(self.source,self.fields,self.states))
        self.patch.start();self.addCleanup(self.patch.stop)
        self.state_patch=patch.object(sched,'audit_states',return_value={'source_seed_sha256':'s'})
        self.state_patch.start();self.addCleanup(self.state_patch.stop)

    def test_all_original_candidates_accounted_for(self):
        s,fields,states,ready,early=sched.planned_catalog(self.plan)
        self.assertEqual(len(fields),4149)
        self.assertEqual(len(states),350)
        self.assertEqual(len(ready),4)
        self.assertEqual(len(early),2)
        self.assertTrue(all(not x['authenticated_replay_authorized'] for x in states))

    def test_five_fixed_seeds_exact_and_deterministic(self):
        for seed in sched.FIXED_SEEDS:
            first,_,_,_=sched.make_schedule(self.plan,seed=seed,budget=5)
            second,_,_,_=sched.make_schedule(self.plan,seed=seed,budget=5)
            self.assertEqual(first['selected_cases'],second['selected_cases'])
            self.assertEqual(len(first['selected_cases']),len(set(map(json.dumps,first['selected_cases']))))
        with self.assertRaises(ValueError):sched.make_schedule(self.plan,seed=700,budget=1)

    def test_refuses_budget_overrun_without_hidden_recycling(self):
        with self.assertRaisesRegex(ValueError,'exceeds'):
            sched.make_schedule(self.plan,seed=sched.FIXED_SEEDS[0],budget=7)

    def test_fresh_link_auth_mapping_is_not_implicitly_authorized(self):
        s,_,_,_=sched.make_schedule(self.plan,seed=sched.FIXED_SEEDS[0],budget=3)
        self.assertEqual(s['authenticated_state_replay_authorized_count'],0)
        self.assertEqual(s['state_requires_auth_or_other_review'],348)

    def test_schedule_hashes_detect_manifest_tampering(self):
        original=sched.inventory
        out=self.path/'schedule'
        # Real CLI generated plans require fully valid source audit. Create
        # same frozen result with exact deterministic serialization here.
        s,batches,states,fields=sched.make_schedule(self.plan,seed=sched.FIXED_SEEDS[0],budget=3)
        out.mkdir();s['plan_dir']=str(self.plan)
        s['sources']['plan_summary_sha256']=sched.digest(self.plan/'summary.json')
        hashes={}
        for n, batch in enumerate(batches,1):
            f=out/f'manifest_{n:03d}.json'
            f.write_text(json.dumps(batch,indent=2)+'\n')
            hashes[f.name]=sched.digest(f)
        s['manifest_sha256']=hashes
        (out/'schedule.json').write_text(json.dumps(s))
        a,plan,ms=inspect_schedule(out)
        self.assertEqual(len(ms),1)
        ms[0].write_text('{}')
        with self.assertRaises(Stage339BatchError):inspect_schedule(out)

if __name__=='__main__':unittest.main()
