"""Offline source-and-coverage-limit checks for original state seed inventory."""
from __future__ import annotations
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
import audit_stage337_eligibility as auditor

class TestStateEligibilityAudit(unittest.TestCase):
    def test_real_original_350_seed_audit_has_no_silent_exclusion(self):
        # Generate a fresh controlled Stage3.3.1 report in a temporary directory.
        # This test is self-contained on Ubuntu, not dependent on earlier reports
        # or user environment variables selecting augmented XML metadata.
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)/'source_plan'
            completed=subprocess.run([sys.executable,
                str(ROOT/'scripts/plan_stage33_mutations.py'),
                '--out',str(folder)],cwd=str(ROOT),capture_output=True,text=True)
            self.assertEqual(completed.returncode,0,completed.stdout+'\n'+completed.stderr)
            report=auditor.audit(folder)
            self.assertEqual(report['all_original_seeds'],350)
            self.assertEqual(report['eligible_fresh_link_only'],90)
            self.assertEqual(report['blocked_no_state_reinterpretation'],260)
            self.assertEqual(len(report['individual_seeds']),350)
            self.assertEqual([x['state_seed_index_1_based'] for x in report['individual_seeds']],list(range(1,351)))
            self.assertIn('NOT authenticated Passkey state coverage',report['important_limit'])
    def test_repo_report_path_is_refused(self):
        with patch.object(auditor,'audit',return_value={'all_original_seeds':350,'eligible_fresh_link_only':90,
                'blocked_no_state_reinterpretation':260,'blocked_reasons':{}}):
            self.assertEqual(auditor.main(['--plan-dir','/notreal',
                '--out',str(ROOT/'report_should_never_be_created.json')]),2)
    def test_reports_cannot_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as td:
            output=Path(td)/'already.json';output.write_text('existing evidence')
            with patch.object(auditor,'audit',return_value={}):
                self.assertEqual(auditor.main(['--plan-dir','/notreal',
                    '--out',str(output)]),2)
            self.assertEqual(output.read_text(),'existing evidence')

if __name__=='__main__':unittest.main()
