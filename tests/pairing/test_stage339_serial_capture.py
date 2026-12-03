import sys
import tempfile
import types
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from scripts.stage339_capture_esp32_serial import capture

class TestSerialLogger(TestCase):
    def test_appends_without_replacing_existing_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'esp32.log'
            path.write_bytes(b'OLD\n')
            class Dummy:
                def __init__(self,*args,**kwargs):self.data=[b'NEW\n']
                def __enter__(self):return self
                def __exit__(self,*args):return False
                def read(self,n):
                    if self.data:return self.data.pop(0)
                    raise KeyboardInterrupt()
            with patch.dict(sys.modules,{'serial':types.SimpleNamespace(Serial=Dummy)}):
                with self.assertRaises(KeyboardInterrupt):capture('COM5',115200,path)
            self.assertEqual(path.read_bytes(),b'OLD\nNEW\n')
