"""Host finance F03 exact role mapping and negative grammar. Never accesses Docker."""
import hashlib,json,os,runpy,sys,tempfile
from pathlib import Path
os.environ["BENCH_RUNTIME_IMAGE"]="sha256:"+"a"*64
os.environ["BENCH_NODE_IMAGE"]="sha256:"+"b"*64
os.environ["BENCH_RESERVE_GIB"]="8.8"
here=Path(__file__).resolve().parent;sys.path.insert(0,str(here.parent))
repo=here.parents[2]
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp).resolve();(root/"bridge").mkdir()
 old=sys.argv;sys.argv=["test",str(root)]
 try:m=runpy.run_path(str(here/"host-controller.py"))
 finally:sys.argv=old
 g=m["Control"].request.__globals__
 class EngineTouched(BaseException):pass
 def forbidden(*a,**k):raise EngineTouched("Unexpected Docker invocation")
 g["cmd"]=forbidden
 assert m["IMAGES"]=={"node":os.environ["BENCH_NODE_IMAGE"],"python":os.environ["BENCH_RUNTIME_IMAGE"]}
 roles=m["ROLE"];assert len(roles)==9
 pins={row["sha256"] for row in json.loads((repo/"manifest.json").read_bytes())["files"] if row["path"].startswith(("environments/","scenarios/","portable/overlay/","specialty/finance/F03/overlay/"))}
 for role,profile in roles.items():
  assert m["role_for"]("f03-proof-"+role+"-"+"1"*32)==role
  assert set(profile["source_hashes"].values())<=pins
 c=m["Control"]()
 bad=[["system","prune"],["image","inspect","sha256:"+"c"*64],["container","inspect","foreign"],["container","rm","foreign"],["network","rm","foreign"],["network","create","--driver","host","name"],["container","create","--name","foreign"],["exec","foreign","sh"],["stop","--time","2","foreign"],["volume","create","foreign"]]
 for a in bad:
  try:c.request(a)
  except (ValueError,IndexError):pass
  else:raise AssertionError("unexpected policy acceptance")
 print("9 role identities, 10 negative grammar checks; no Docker calls")
