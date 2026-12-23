import os
os.environ.setdefault("BENCH_NODE_IMAGE","sha256:"+"a"*64)
os.environ.setdefault("BENCH_PYTHON_IMAGE","sha256:"+"b"*64)
os.environ.setdefault("BENCH_RUNTIME_IMAGE","sha256:"+"c"*64)
os.environ.setdefault("BENCH_RESERVE_GIB","8.8")
import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
"""Host RPC grammar and immutable ownership tests, mocked engine only."""
import importlib.util,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("host",Path(__file__).with_name("host-controller.py"));host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
class EngineTouched(BaseException):pass
class Host(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();p=Path(self.t.name);self.bridge=p/"bridge";self.private=p/"private";self.bridge.mkdir();self.private.mkdir()
  self.req=self.bridge/"requests"/("a"*32);self.req.mkdir(parents=True)
  self.c=host.Control(self.bridge,self.private,{"platform":"Windows"},Path(__file__).resolve().parents[3]);self.name="f01-window-"+"1"*12+"-archive";self.ident="a"*64;self.c.containers[self.name]=self.ident
 def tearDown(self):self.t.cleanup()
 def test_no_engine_on_rejected(self):
  bad=[["exec",self.name,"sh"],["cp",self.name+":/etc/passwd","/bridge/readback/"+self.req.name+".bin"],["rm","-f","alien"],["network","create","--internal","--subnet","0.0.0.0/0","--label","purpose=f01-window-111111111111","f01-window-111111111111"],["run","--privileged","--name",self.name],["image","inspect","sha256:"+"f"*64],["volume","prune"]]
  with patch.object(self.c,"cmd",side_effect=EngineTouched):
   for a in bad:
    with self.subTest(a=a):
     with self.assertRaises((ValueError,IndexError,KeyError)):self.c.request(a,self.req)
 def test_exact_exec_id(self):
  with patch.object(self.c,"inspect",return_value={}),patch.object(self.c,"cmd",return_value={"code":0,"out":"{}","err":""}) as cmd:
   self.c.request(["exec",self.name,"/bin/archive","state"],self.req)
   cmd.assert_called_once_with(["exec",self.ident,"/bin/archive","state"],b"")
 def test_detached_create_verify_start_exact_id(self):
  name=self.name;ident=self.ident
  self.c.containers.clear();commands=[];verifications=[]
  def prepare(a):
   self.c.containers[name]=name
   return ["run","-d","--sealed-role-command"],name,False
  def cmd(a,*args):
   commands.append(a);return {"code":0,"out":ident if a[0]=="create" else "", "err":""}
  def verify(n):
   verifications.append((n,len(commands)));self.c.containers[n]=ident
  with patch.object(self.c,"prepare_run",side_effect=prepare),patch.object(self.c,"cmd",side_effect=cmd),patch.object(self.c,"verify_run",side_effect=verify):
   result=self.c.request(["run","-d"],self.req)
  self.assertEqual(commands,[["create","--sealed-role-command"],["container","start",ident]])
  self.assertEqual(verifications,[(name,1),(name,2)])
 def test_wrong_created_id_prevents_start(self):
  self.c.containers.clear();calls=[]
  def prepare(a):
   self.c.containers[self.name]=self.name
   return ["run","-d","--sealed-role-command"],self.name,False
  def cmd(a,*args):
   calls.append(a);return {"code":0,"out":self.ident,"err":""}
  def verify(n):self.c.containers[n]="b"*64
  with patch.object(self.c,"prepare_run",side_effect=prepare),patch.object(self.c,"cmd",side_effect=cmd),patch.object(self.c,"verify_run",side_effect=verify):
   with self.assertRaises(ValueError):self.c.request(["run","-d"],self.req)
  self.assertEqual(calls,[["create","--sealed-role-command"]])
 def test_exact_remove_id(self):
  with patch.object(self.c,"inspect",return_value={}),patch.object(self.c,"cmd",return_value={"code":0,"out":"","err":""}) as cmd:
   self.c.request(["rm","-f",self.name],self.req);cmd.assert_called_once_with(["rm","-f",self.ident])
 def test_duplicate_atomic_denied(self):
  p=self.req/"result.json";host.atomic(p,{"code":0})
  with self.assertRaises(ValueError):host.atomic(p,{"code":1})
  self.assertIn(b'"code": 0',p.read_bytes())
 def test_preexisting_temp_denied(self):
  p=self.req/"result.json";(self.req/"result.tmp").write_bytes(b"prior")
  with self.assertRaises(ValueError):host.atomic(p,{"code":0})
 def test_preexisting_gate_never_touches_engine(self):
  for name in ("result.json","result.tmp","out-00000000.bin"):
   p=self.req/name;p.write_bytes(b"existing")
   with patch.object(self.c,"cmd",side_effect=EngineTouched):
    with self.assertRaises(ValueError):self.c.request(["exec",self.name,"/bin/archive","state"],self.req)
   p.unlink()
 def test_real_directory_junction(self):
  if __import__("platform").system()!="Windows":self.skipTest("Windows junction")
  import subprocess
  dest=self.bridge/"actual";dest.mkdir();link=self.bridge/"junction"
  p=subprocess.run(["cmd.exe","/d","/c","mklink","/J",str(link),str(dest)],capture_output=True)
  if p.returncode:self.skipTest("junction creation not permitted")
  try:self.assertFalse(host.safe_path(link,True))
  finally:link.rmdir()
 def test_actual_file_symlink(self):
  target=self.req/"actual";target.write_bytes(b"x");link=self.req/"eof"
  try:link.symlink_to(target)
  except OSError:self.skipTest("symlink unsupported")
  try:self.assertFalse(host.safe_path(link))
  finally:link.unlink()
 def test_inspect_engine_id_mismatch(self):
  row={"Name":"/"+self.name,"Id":"b"*64,"Config":{"Labels":{host.OWNER:self.c.token}}}
  import json
  with patch.object(self.c,"cmd",return_value={"code":0,"out":json.dumps([row]),"err":""}):
   with self.assertRaises(ValueError):self.c.inspect("container",self.name)
if __name__=="__main__":unittest.main()