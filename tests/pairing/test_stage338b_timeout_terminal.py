"""Stage338b terminal regression: the BLE probe must receive passkey input.

These tests run exclusively against an isolated pseudo-terminal and simulated
Python input(); they perform NO BLE, LLM or source modifications.

In the negative control, background GNU timeout may itself be STOPPED by the
terminal driver. A fixed-duration watchdog is therefore an expected result;
requiring that process to exit on its own was a test-harness error.
"""
from __future__ import annotations

import ast
import os
import pty
import select
import selectors
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def command_from_actual_fuzz_loop():
    tree = ast.parse((ROOT / 'srcs/Test_Seq_Generation/SemFuzz.py').read_text())
    fuzzer = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Fuzz_Session')
    method = next(n for n in fuzzer.body if isinstance(n, ast.FunctionDef) and n.name == '_fuzz_integrated_passkey')
    prefix = []
    for node in ast.walk(method):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        tgt = node.targets[0]
        if not isinstance(tgt, ast.Name) or tgt.id != 'command' or not isinstance(node.value, ast.BinOp):
            continue
        left = node.value.left
        if isinstance(left, ast.List):
            values = [ast.literal_eval(x) for x in left.elts]
            if values and values[0] == 'timeout':
                prefix = values
    assert prefix, 'Cannot locate actual integrated loop timeout command'
    return prefix


def interactive_trial(prefix, duration_seconds=8):
    """Simulate the *real* inherited terminal input, without any radio activity.

    The nested helper uses nonblocking output and a bounded watchdog so it can
    kill/reap a STOPPED background timeout process group. The old test assumed
    the background process would exit by itself, which is not guaranteed.
    """
    pid, master = pty.fork()
    if pid == 0:
        child_code = (
            "import sys; token=input('Stage338b Passkey prompt: '); "
            "print('STAGE338B_INPUT_ACCEPTED='+token,flush=True)"
        )
        proc = subprocess.Popen(
            [*prefix, sys.executable, '-u', '-c', child_code],
            stdin=None, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            bufsize=0,
        )
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        # Always exit even if the negative-control timeout process is stopped.
        deadline = time.monotonic() + max(2.0, duration_seconds - 2.0)
        forced_watchdog = False
        try:
            while time.monotonic() < deadline:
                for key, _ in selector.select(timeout=0.1):
                    chunk = os.read(key.fd, 4096)
                    if chunk:
                        os.write(1, chunk)
                    else:
                        selector.unregister(key.fileobj)
                if proc.poll() is not None and not selector.get_map():
                    break
            else:
                forced_watchdog = True
        finally:
            selector.close()
            if proc.poll() is None:
                # Background GNU timeout has its own process group and may
                # be STOPPED. Kill that group including its simulated child.
                # --foreground stays in our own group; kill only the command.
                try:
                    process_group = os.getpgid(proc.pid)
                    if process_group != os.getpgrp():
                        os.killpg(process_group, signal.SIGKILL)
                    else:
                        proc.kill()
                except ProcessLookupError:
                    pass
                proc.wait()
        code = 124 if forced_watchdog else proc.returncode
        os._exit(code if code is not None and 0 <= code <= 255 else 125)

    output = b''
    entered = False
    exit_code = None
    deadline = time.monotonic() + duration_seconds
    reaped = False
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b''
                if chunk:
                    output += chunk
                    if b'Stage338b Passkey prompt:' in output and not entered:
                        os.write(master, b'123456\n')
                        entered = True
            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited:
                reaped = True
                exit_code = os.waitstatus_to_exitcode(status)
                break
    finally:
        if not reaped:
            # Parent watchdog is a genuine setup/harness failure. Clean up.
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        os.close(master)
    return output.decode(errors='replace'), exit_code


@unittest.skipUnless(sys.platform.startswith('linux') and hasattr(pty, 'fork'),
                     'Requires Linux pseudo-terminal and GNU timeout')
class TestGNUTimeoutForeground(unittest.TestCase):
    def test_real_fuzz_loop_uses_foreground_inherited_stdin(self):
        prefix = command_from_actual_fuzz_loop()
        self.assertEqual(prefix[0], 'timeout')
        self.assertIn('--foreground', prefix)
        self.assertIn('--signal=INT', prefix)
        self.assertIn('--kill-after=15s', prefix)
        self.assertIn('240s', prefix)

    def test_nested_child_input_reaches_exact_passkey_when_foreground(self):
        prefix = command_from_actual_fuzz_loop()
        output, exit_code = interactive_trial(prefix)
        self.assertIn('Stage338b Passkey prompt:', output)
        self.assertIn('STAGE338B_INPUT_ACCEPTED=123456', output)
        self.assertEqual(exit_code, 0)

    def test_control_shows_background_timeout_cannot_read_terminal(self):
        # Negative control: observed output is a prompt, NOT accepted input.
        # A stalled background process may require the watchdog to terminate;
        # that is EXPECTED rather than a requirement that timeout itself exit.
        prefix = ['timeout', '--signal=INT', '--kill-after=1s', '1s']
        output, exit_code = interactive_trial(prefix)
        self.assertIn('Stage338b Passkey prompt:', output)
        self.assertNotIn('STAGE338B_INPUT_ACCEPTED=123456', output)
        self.assertIsNotNone(exit_code)
        self.assertNotEqual(exit_code, 0)


if __name__ == '__main__':
    unittest.main()
