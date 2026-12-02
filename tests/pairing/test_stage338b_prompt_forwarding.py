"""Regression tests for interactive child output without a trailing newline.

All tests use a fake local Python process. No Bluetooth or LLM calls.
"""
from __future__ import annotations
import io
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

from scripts.run_stage337_campaign import _run_case, CampaignError


class PromptForwardingTests(unittest.TestCase):
    def _temp_case(self, home):
        result=home/'bsfuzzer_verification'/'fake_case'/'probe_result.json'
        result.parent.mkdir(parents=True, exist_ok=True)
        result.write_text('{"status": "test_only"}\n')
        return result

    def test_incomplete_prompt_is_forwarded_before_newline(self):
        """The old line reader would block until the fake child released its newline."""
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); home=base/'home'; home.mkdir()
            result=self._temp_case(home)
            release=base/'go.txt'
            program=base/'fake_child.py'
            program.write_text('''import sys,time
from pathlib import Path
sys.stdout.write("Enter the 6-digit passkey shown on the target: ")
sys.stdout.flush()
release=Path(sys.argv[1])
for _ in range(200):
    if release.exists(): break
    time.sleep(.01)
print("\\nPROBE_RESULT=" + sys.argv[2],flush=True)
''')
            log=base/'PRIVATE.log'
            answer={}; seen=io.StringIO()
            def worker():
                try: answer['result']=_run_case([sys.executable, '-u', str(program), str(release), str(result)],log)
                except Exception as exc: answer['exception']=exc
            with patch.object(Path,'home',return_value=home), redirect_stdout(seen):
                thread=threading.Thread(target=worker,daemon=True)
                thread.start()
                prompt_visible=False
                try:
                    deadline=time.monotonic()+1.5
                    while time.monotonic()<deadline:
                        if log.exists() and 'Enter the 6-digit passkey' in log.read_text():
                            prompt_visible=True
                            break
                        time.sleep(.02)
                finally:
                    release.touch()  # always release child, even on test failure
                    thread.join(timeout=4)
                self.assertFalse(thread.is_alive(),'fake child did not exit')
                self.assertTrue(prompt_visible,'prompt was hidden until child emitted a newline')
                self.assertNotIn('exception',answer,repr(answer.get('exception')))
                self.assertEqual(answer['result'],(0,result.resolve()))
                self.assertIn('Enter the 6-digit passkey',seen.getvalue())

    def test_operator_input_prompt_visible_before_passkey_is_supplied(self):
        """Integration test: parent forwards real input() prompt before stdin data."""
        import os
        import select
        import subprocess
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp);home=base/'home';home.mkdir()
            result=self._temp_case(home)
            child=base/'prompt.py'
            child.write_text('''import sys
value=input("Enter the 6-digit passkey shown on the target: ")
if value != "123456": raise SystemExit(9)
print("\\nPROBE_RESULT="+sys.argv[1],flush=True)
''')
            wrapper=base/'wrapper.py'
            wrapper.write_text('''import sys
from scripts.run_stage337_campaign import _run_case
code,result=_run_case([sys.executable,"-u",sys.argv[1],sys.argv[2]],sys.argv[3])
print("WRAPPER_EXIT="+str(code),flush=True)
''')
            from scripts.run_stage337_campaign import ROOT
            env=os.environ.copy(); env['HOME']=str(home)
            env['PYTHONPATH']=str(ROOT)+os.pathsep+env.get('PYTHONPATH','')
            proc=subprocess.Popen(
                [sys.executable,str(wrapper),str(child),str(result),str(base/'private.log')],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,cwd=str(ROOT),env=env,bufsize=0)
            seen=b''
            try:
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and b'Enter the 6-digit passkey' not in seen:
                    readable,_,_=select.select([proc.stdout],[],[],.2)
                    if readable:
                        chunk=os.read(proc.stdout.fileno(),4096)
                        if not chunk:break
                        seen+=chunk
                self.assertIn(b'Enter the 6-digit passkey',seen,
                              'operator never sees passkey prompt before supplying input')
                proc.stdin.write(b'123456\n')
                proc.stdin.flush()
                proc.stdin.close()
                remainder=proc.stdout.read()
                code=proc.wait(timeout=5)
                self.assertEqual(code,0,(seen+remainder).decode(errors='replace'))
                self.assertIn(b'WRAPPER_EXIT=0',seen+remainder)
                self.assertIn('PROBE_RESULT=',(base/'private.log').read_text())
            finally:
                if proc.poll() is None:
                    proc.kill();proc.wait(timeout=3)

    def test_preserves_result_marker_split_across_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); home=base/'home';home.mkdir()
            result=self._temp_case(home)
            program=base/'split.py'
            program.write_text('''import sys,time
print("BEFORE",flush=True)
sys.stdout.write("PROBE_RES")
sys.stdout.flush()
time.sleep(.05)
print("ULT=" + sys.argv[1],flush=True)
''')
            log=base/'log'
            with patch.object(Path,'home',return_value=home), redirect_stdout(io.StringIO()):
                code,saved=_run_case([sys.executable,str(program),str(result)],log)
            self.assertEqual(code,0)
            self.assertEqual(saved,result.resolve())
            self.assertIn('PROBE_RESULT='+str(result), log.read_text())

    def test_nonzero_exit_is_preserved_for_fail_closed_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp);home=base/'home';home.mkdir()
            result=self._temp_case(home)
            program=base/'exits.py'
            program.write_text('''import sys
print("PROBE_RESULT="+sys.argv[1],flush=True)
raise SystemExit(2)
''')
            with patch.object(Path,'home',return_value=home), redirect_stdout(io.StringIO()):
                code,saved=_run_case([sys.executable,str(program),str(result)],base/'log')
            self.assertEqual(code,2)
            self.assertEqual(saved,result.resolve())

    def test_missing_result_marker_still_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp);home=base/'home';home.mkdir()
            with patch.object(Path,'home',return_value=home), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(CampaignError,'exactly one PROBE_RESULT'):
                    _run_case([sys.executable,'-c','print("no result")'],base/'log')

if __name__=='__main__': unittest.main()
