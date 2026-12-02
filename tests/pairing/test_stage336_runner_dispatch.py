"""Offline regression checks: Stage 3.3.5 routes each seed to its actual executor.

Does not instantiate a BLE dongle and must never contact the ESP32.
"""
from pathlib import Path
from contextlib import redirect_stderr
import io
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_stage335_validation as stage335


class Stage336DispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.plan_dir = Path(self.temp.name)

    def command(self, name, live=False):
        return stage335.args_for(stage335.case_by_name(name),
                plan_dir=self.plan_dir, stage_timeout=8, observe_seconds=8, live=live)

    def test_all_ten_cases_use_only_the_reviewed_original_executor(self):
        self.assertEqual(len(stage335.CASES), 10)
        for case in stage335.CASES:
            with self.subTest(case=case.name):
                cmd = self.command(case.name)
                expected = ('run_stage333_one_mutation.py' if case.target in ('random', 'dhkey_check')
                            else 'run_stage334_probe.py')
                self.assertEqual(Path(cmd[1]).name, expected)
                self.assertEqual(cmd[2], '--plan')
                self.assertEqual(cmd[cmd.index('--target')+1], case.target)
                self.assertEqual(cmd[cmd.index('--seed-index')+1], str(case.index))
                self.assertNotIn('--live', cmd)
                if case.confirm_followup:
                    self.assertIn('--confirm-followup-random', cmd)
                else:
                    self.assertNotIn('--confirm-followup-random', cmd)

    def test_random_round20_is_stage333_and_exact_round(self):
        cmd = self.command('random_round20')
        self.assertTrue(cmd[1].endswith('run_stage333_one_mutation.py'))
        self.assertEqual(cmd[cmd.index('--round')+1], '20')
        self.assertNotIn('--confirm-followup-random',cmd)

    def test_dhkey_check_is_stage333_with_no_round_argument(self):
        cmd = self.command('dhkey_check')
        self.assertTrue(cmd[1].endswith('run_stage333_one_mutation.py'))
        self.assertNotIn('--round',cmd)
        self.assertNotIn('--confirm-followup-random',cmd)

    def test_confirm_round20_remains_stage334(self):
        cmd = self.command('confirm_round20')
        self.assertTrue(cmd[1].endswith('run_stage334_probe.py'))
        self.assertEqual(cmd[cmd.index('--round')+1], '20')
        self.assertNotIn('--confirm-followup-random',cmd)

    def test_confirm_continuation_only_opt_in_for_reviewed_confirm_case(self):
        cmd = self.command('confirm_round20_with_random')
        self.assertTrue(cmd[1].endswith('run_stage334_probe.py'))
        self.assertEqual(cmd.count('--confirm-followup-random'),1)

    def test_live_routes_one_case_no_campaign(self):
        cmd=self.command('random_round20',live=True)
        self.assertIn('--live',cmd)
        self.assertNotIn('--plan',cmd)
        self.assertTrue(cmd[1].endswith('run_stage333_one_mutation.py'))

    def test_no_live_without_user_acknowledgement(self):
        with patch.object(stage335, 'review_original_indices',return_value={}), \
             patch.object(stage335.subprocess,'run') as run:
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    stage335.main(['--live','--case','random_round20','--plan-dir',str(self.plan_dir)])
            self.assertNotEqual(error.exception.code,0)
            run.assert_not_called()

    def test_missing_plan_directory_blocks_all_modes(self):
        case = stage335.case_by_name('random_round20')
        with self.assertRaisesRegex(ValueError,'Planning directory missing'):
            stage335.args_for(case,plan_dir=Path(self.temp.name)/'missing',
                              stage_timeout=8,observe_seconds=8,live=True)

    def test_bad_timeouts_are_rejected(self):
        case = stage335.case_by_name('random_round20')
        with self.assertRaisesRegex(ValueError,'Timeouts must be positive'):
            stage335.args_for(case,plan_dir=self.plan_dir,stage_timeout=0,
                              observe_seconds=8,live=False)


if __name__=='__main__':
    unittest.main()
