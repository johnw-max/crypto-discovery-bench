import os
os.environ.setdefault("BENCH_NODE_IMAGE","sha256:"+"a"*64)
os.environ.setdefault("BENCH_PYTHON_IMAGE","sha256:"+"b"*64)
os.environ.setdefault("BENCH_RUNTIME_IMAGE","sha256:"+"c"*64)
os.environ.setdefault("BENCH_RESERVE_GIB","8.8")
import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
"""Offline grammar replay with actual original role command construction; NO Docker."""
import unittest,tempfile,types,sys,io,tarfile,json,hashlib,ipaddress
from pathlib import Path
from unittest.mock import patch
from policy import *
ROOT=Path(__file__).resolve().parent;REPO=Path(__file__).resolve().parents[3]
s=types.ModuleType("settings")
for k,v in dict(KIT=ROOT/"overlay",SSL=Path("openssl"),NODE=Path("node"),GO=Path("go"),ZIG=Path("gcc"),DOCKER=Path("docker-proxy"),SCRATCH=ROOT,PIPE="f01-host-rpc",IMAGE=NODE).items():setattr(s,k,v)
sys.modules["settings"]=s;sys.path.insert(0,str(ROOT/"scenario"))
import deployment,employee,publication,deposits
class Capture(Exception):pass
def normalized(a):
 a=list(map(str,a));a=a[3:] if a[1:3]==["--host","f01-host-rpc"] else a
 name=a[a.index("--name")+1];family,role,token=classify(name)
 if family!="loan":
  folder,dst,_=role_files(family,role);i=a.index("--mount")+1
  a[i]=(f"type=bind,source=/bridge/sealed/{name}/{folder},target=/app,readonly" if family=="isolated" else f"type=bind,src=/bridge/sealed/{name}/{folder},dst=/input,readonly")
 return a

class Policy(unittest.TestCase):
 def setUp(self):
  self.loan="f01-window-"+"1"*12;self.rate="f01-rate-"+"2"*12;self.ledger="f01-ledger-"+"3"*12
  self.nets={self.loan:ipaddress.ip_network("10.254.241.0/28"),self.rate:ipaddress.ip_network("10.247.94.0/29"),self.ledger:ipaddress.ip_network("10.247.94.8/29")}
  self.imgs={self.loan+"-"+r+":local":"sha256:"+str(i+1)*64 for i,r in enumerate(ROLES)}
  self.t=tempfile.TemporaryDirectory();self.folder=Path(self.t.name)
 def tearDown(self):self.t.cleanup()
 def test_original_isolated(self):
  for slug,(uid,folder,script,label) in ISOLATED.items():
   p=self.folder/folder;p.mkdir();source=s.KIT/("f01_staff_materials/operator.mjs" if slug=="sign" else "closing-control.mjs");(p/script).write_bytes(source.read_bytes())
   name="f01-"+slug+"-"+"a"*16
   a=normalized(employee.command(name,p,1,folder))
   self.assertTrue(run_request(a,self.nets,self.imgs)[-1])
   bad=a.copy();bad[bad.index("--network=none")]="--network=host"
   with self.assertRaises(ValueError):run_request(bad,self.nets,self.imgs)
 def test_original_loan_roles(self):
  loan=deployment.Loan(self.folder);loan.prefix=self.loan;loan.images={r:{"image":self.imgs[self.loan+"-"+r+":local"]} for r in ROLES}
  for role,n in (("intake",None),("archive",None),("reporter",1),("reporter",2)):
   calls=[]
   with patch.object(deployment,"docker",side_effect=lambda *a,**kw:calls.append(a) or "a"*64):loan.start(role,n)
   a=normalized(calls[0]);self.assertEqual(run_request(a,self.nets,self.imgs)[1],"loan")
   bad=a.copy();bad[bad.index("--read-only")]="--privileged"
   with self.assertRaises(ValueError):run_request(bad,self.nets,self.imgs)
 def test_original_rate_roles(self):
  run={"label":self.rate,"ip":{"source":str(self.nets[self.rate][2]),"cache":str(self.nets[self.rate][3])}}
  for role in ("source","cache"):
   calls=[]
   def capture(*a,**kw):calls.append(a);raise Capture
   with patch.object(publication,"docker",side_effect=capture):
    with self.assertRaises(Capture):publication.start(run,role,self.folder/role)
   a=normalized(calls[0]);self.assertEqual(run_request(a,self.nets,self.imgs)[1],"rate")
   bad=a.copy();bad[bad.index("--ip")+1]="1.1.1.1"
   with self.assertRaises(ValueError):run_request(bad,self.nets,self.imgs)
 def test_original_ledger_roles(self):
  src=self.folder/"origin";dst=self.folder/"audit";src.mkdir();dst.mkdir()
  for n in LEDGER_FILES["source"]:(src/n).write_bytes(b"fixture")
  for n in LEDGER_FILES["audit"]:(dst/n).write_bytes(b"fixture")
  calls=[]
  def capture(*a):calls.append(a);return "a"*64 if len(calls)==1 else (_ for _ in ()).throw(Capture())
  with patch.object(deposits,"docker",side_effect=capture):
   with self.assertRaises(Capture):deposits.work_session({},1,self.ledger,PYTHON,src,dst,str(self.nets[self.ledger][2]),str(self.nets[self.ledger][3]),"a"*64)
  self.assertEqual(len(calls),2)
  for a in calls:self.assertEqual(run_request(normalized(a),self.nets,self.imgs)[1],"ledger")
 def test_network_exact_and_denials(self):
  for name,block in self.nets.items():
   a=["create","--internal","--subnet",str(block),"--label",network_info(name)[0]+"="+name,name]
   self.assertEqual(network_request(a),(name,block))
   a[1]="--external"
   with self.assertRaises(ValueError):network_request(a)
  with self.assertRaises(ValueError):network_request(["create","--internal","--subnet","0.0.0.0/0","--label","purpose="+self.loan,self.loan])
 def test_exec_permitted_and_rejected(self):
  exec_request(self.loan+"-intake",["/bin/intake","state"],False,b"")
  exec_request(self.loan+"-archive",["/bin/archive","stale-check","2"],False,b"")
  exec_request(self.loan+"-reporter1",["/bin/reporter","enroll","1"],True,b'{"Stage":1,"Pins":{},"Signer":""}')
  exec_request(self.rate+"-cache",["node","/input/reader.mjs"],False,b"")
  exec_request(self.ledger+"-audit",["python","-I","-B","audit.py","--check-control"],False,b"")
  exec_request(self.ledger+"-source",["python","-I","-B","-c",READBACK_CODE,"/input",*sorted(LEDGER_FILES["source"]-{"ephemeral.key"})],False,b"")
  exec_request(self.ledger+"-audit",["python","-I","-B","-c","from shutil import copyfile; "+"; ".join(f"copyfile('/input/{f}','{f}')" for f in sorted(LEDGER_FILES["audit"]))],False,b"")
  for name,a,i,b in [(self.loan+"-intake",["sh"],False,b""),(self.loan+"-archive",["/bin/archive","stale-check","1"],False,b""),(self.rate+"-source",["node","/input/reader.mjs"],False,b""),(self.ledger+"-audit",["python","-I","-B","-c","import os; os.system('whoami')"],False,b""),(self.ledger+"-source",["python","-I","-B","-c",READBACK_CODE,"/input","ephemeral.key"],False,b"")]:
   with self.assertRaises(ValueError):exec_request(name,a,i,b)
 def test_tar_grammar_only_not_runtime(self):
  p=self.folder/"intake.tar";elf=bytearray(64);elf[:6]=b"\x7fELF\x02\x01";elf[18:20]=b"\x3e\x00"
  bom={"role":"intake","platform":"linux/amd64","runtime":"Go static","binary_sha256":hashlib.sha256(elf).hexdigest(),"sources":{f:source_sha(REPO,"scenarios/F01/"+f) for f in ("wire.go","identity.go","intake.go")}}
  def write(extra=False):
   with tarfile.open(p,"w") as t:
    for name,data,mode in [("bin/intake",bytes(elf),0o555),("bom.json",json.dumps(bom).encode(),0o444)]+([("../escape",b"x",0o555)] if extra else []):
     info=tarfile.TarInfo(name);info.size=len(data);info.mode=mode;t.addfile(info,io.BytesIO(data))
  write();self.assertEqual(set(tar_inspect(p,"intake",REPO)),{"bin/intake","bom.json"})
  write(True)
  with self.assertRaises(ValueError):tar_inspect(p,"intake",REPO)
 def test_source_pins(self):
  for rel,hashv in SOURCE_PINS.items():self.assertEqual(source_sha(REPO,rel),hashv)
 def test_role_bind_static_tamper(self):
  name="f01-sign-"+"a"*16;p=self.folder/"sealed"/name/"n498";p.mkdir(parents=True)
  (p/"operator.mjs").write_bytes((REPO/"scenarios/F01/application/f01_staff_materials/operator.mjs").read_bytes())
  self.assertEqual(read_role_source(self.folder,name,"isolated","sign",REPO)[0],p)
  (p/"operator.mjs").write_bytes(b"tampered")
  with self.assertRaises(ValueError):read_role_source(self.folder,name,"isolated","sign",REPO)

if __name__=="__main__":unittest.main()