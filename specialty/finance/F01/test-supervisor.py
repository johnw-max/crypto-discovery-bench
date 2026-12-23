import os
os.environ.setdefault("BENCH_NODE_IMAGE","sha256:"+"a"*64)
os.environ.setdefault("BENCH_PYTHON_IMAGE","sha256:"+"b"*64)
os.environ.setdefault("BENCH_RUNTIME_IMAGE","sha256:"+"c"*64)
os.environ.setdefault("BENCH_RESERVE_GIB","8.8")
"""Pure receipt/admission checks only; no Docker calls."""
import importlib.util,unittest,copy
from pathlib import Path
spec=importlib.util.spec_from_file_location("supervise",Path(__file__).with_name("supervise-f01.py"));s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
class Supervisor(unittest.TestCase):
 def fixture(self):
  return {"case":"F01","status":"PASS","steps":s.STEPS,"independent_verify":True,"indices":[{"window":n,"level":level,"sha256":"a"*64} for n,level in s.INDEX_KEYS],"windows":{"1":"b"*64,"2":"c"*64}}
 def log(self):return "employee signature\r\nREADY F01 1\r\nREADY F01 2\r\nVERIFIED F01\r\nVERIFIED F01\r\n\r\n"
 def test_exact_transcript_trailing_blank(self):self.assertTrue(s.validate_runtime(self.fixture(),self.log()))
 def test_missing_index(self):
  x=self.fixture();x["indices"].pop()
  with self.assertRaises(ValueError):s.validate_runtime(x,self.log())
 def test_duplicate_window(self):
  x=self.fixture();x["steps"]=s.STEPS+["READY F01 2"]
  with self.assertRaises(ValueError):s.validate_runtime(x,self.log())
 def test_false_log(self):
  with self.assertRaises(ValueError):s.validate_runtime(self.fixture(),self.log()+"READY F01 2\n")
 def test_no_independent_verify(self):
  x=self.fixture();x["independent_verify"]=False
  with self.assertRaises(ValueError):s.validate_runtime(x,self.log())
if __name__=="__main__":unittest.main()