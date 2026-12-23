"""Launch the real F01 outer business protocol on the sealed Linux derivative.
Only the bounded F01 file RPC carrier can invoke Docker; no engine socket.
"""
import sys,os,runpy,shutil,hashlib,json,subprocess,types,tempfile
from pathlib import Path
base=Path("/work");repo=Path("/opt/benchmark");inputs=Path("/pilot");bridge=Path("/bridge")
out=base/"f01-specialist";stage=out/"kit";scenario=inputs/"scenario"
GO=Path("/opt/go/bin/go");CC=Path("/usr/bin/gcc");NODE=Path("/opt/node/bin/node");SSL=Path("/usr/bin/openssl")
NODE_IMAGE=os.environ["BENCH_NODE_IMAGE"]
PY_IMAGE=os.environ["BENCH_PYTHON_IMAGE"]
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def require(v,m):
 if not v:raise ValueError(m)
sys.path.insert(0,str(inputs))
from runtime_preflight import check_runtime
check_runtime(repo)
receipt={"status":"INCOMPLETE","case":"F01","scope":"Linux specialist actual execution; no scanner or product claim","steps":[],"indices":[]}
def record(path,v):path.write_text(json.dumps(v,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
try:
 pin=json.loads((inputs/"source-lock.json").read_bytes())
 for rel,h in pin["files"].items():
  f=inputs/rel;require(f.resolve()==f and f.is_file() and f.is_relative_to(inputs) and sha(f)==h,"F01 candidate source drift: "+rel)
 require(sha(GO)=="d9a2fa19c7ef8b57f420012c21f49f235c46f08a68c12077d9c753dbb6ccdc34","Go pin")
 require(sha(CC)=="a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f","C compiler pin")
 out.mkdir();g=runpy.run_path(str(repo/"portable/prepare.py"));g["derive"](repo,stage)
 sup=inputs/"overlay"
 for f in sorted(sup.rglob("*")):
  if f.is_file():
   require(not f.is_symlink(),"linked overlay")
   t=stage/f.relative_to(sup);t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t)
 # Fresh native supplier from the exact public source; no Windows PE execution.
 supplier=repo/"scenarios/suppliers/loan-signer/main.go";source=supplier.read_bytes().replace(b"\r\n",b"\n")
 require(hashlib.sha256(source).hexdigest()=="b40a62b1829cbc4b41f1a0c03a44300cc4a933c58523550957b1ffd97bf1e822","supplier source pin")
 with tempfile.TemporaryDirectory(dir=base,prefix="supplier-") as tmp:
  cache=Path(tmp);goenv={"HOME":str(cache),"PATH":str(GO.parent)+":/usr/bin:/bin","GOCACHE":str(cache/"go"),"GOPATH":str(cache/"gp"),"GOWORK":"off","GOENV":"off","GOFLAGS":"","GOTOOLCHAIN":"local","GOPROXY":"off","GOSUMDB":"off","GOTELEMETRY":"off","GOOS":"linux","GOARCH":"amd64","GOAMD64":"v1","CGO_ENABLED":"0","GOMAXPROCS":"2"}
  (cache/"main.go").write_bytes(source)
  binary=stage/"loan-signer.elf";subprocess.run([GO,"build","-trimpath","-buildvcs=false","-o",binary,"main.go"],cwd=cache,env=goenv,check=True,stdin=subprocess.DEVNULL,timeout=240)
  require(binary.read_bytes()[:5]==b"\x7fELF\x02","supplier not ELF")
 profile=json.loads((stage/"portable-profile.json").read_bytes());profile["profile_id"]="linux-amd64-finance-F01"
 profile["finance_specialty"]={"case":"F01","transport":"strict typed host RPC to local owned Docker resources, no engine socket","overlay_files":{f.relative_to(sup).as_posix():sha(f) for f in sorted(sup.rglob("*")) if f.is_file()},"supplier":{"source_sha256":hashlib.sha256(source).hexdigest(),"compiler_sha256":sha(GO),"binary_sha256":sha(binary),"artifact":"loan-signer.elf","target":"linux-amd64"}}
 profile["not_covered"]=[x for x in profile["not_covered"] if x!="separate financial multi-container workflows"]
 profile["not_covered"].append("Other finance specialists and untested host platforms")
 record(stage/"portable-profile.json",profile);record(stage/"manifest.json",g["inventory"](stage))
 receipt.update(profile_sha256=sha(stage/"portable-profile.json"),manifest_sha256=sha(stage/"manifest.json"),supplier=profile["finance_specialty"]["supplier"])
 proxy=base/"docker-proxy";proxy.write_bytes((inputs/"docker-proxy.py").read_bytes());proxy.chmod(0o700)
 sys.path.insert(0,str(scenario));settings=types.ModuleType("settings");settings.KIT=stage;settings.IMAGE=NODE_IMAGE;settings.PIPE="f01-host-rpc";settings.NODE=NODE;settings.SSL=SSL;settings.GO=GO;settings.ZIG=CC;settings.DOCKER=proxy
 sys.modules["settings"]=settings
 with tempfile.TemporaryDirectory(dir=out,prefix="control-") as tmp:
  settings.SCRATCH=Path(tmp)
  from deployment import Loan,prepare,docker
  for ident in (NODE_IMAGE,PY_IMAGE):
   row=json.loads(docker("image","inspect",ident))[0];c=row["Config"]
   require(row["Id"]==ident and row["Os"]=="linux" and row["Architecture"]=="amd64" and not c.get("Volumes") and not c.get("Healthcheck") and (ident!=PY_IMAGE or not c.get("Entrypoint")),"cached role image mismatch")
  from run import exercise
  from checks import record as seal
  window=runpy.run_path(str(repo/"scenarios/window.py"))
  def index_window(n):
   for level in ("technical","forms"):
    value=window["index"](out,"F01",n,level);path=out/f"window-{n}-{level}.json"
    with path.open("x",encoding="utf8") as f:json.dump(value,f,ensure_ascii=False,sort_keys=True,indent=2)
    receipt["indices"].append({"window":n,"level":level,"sha256":sha(path)})
   receipt["steps"].append(f"READY F01 {n}")
  loan=Loan(prepare(out))
  try:
   loan.deploy()
   result=exercise(out,loan,settings.SCRATCH,settings,types.SimpleNamespace(python_image=PY_IMAGE,pause=False,index_window=index_window))
  finally:loan.cleanup()
  seal(out/"completed.json",result);receipt["steps"].append("VERIFIED F01")
 # A second actual verification after both windows and host-role cleanup.
 native=out/"estate"
 cmd=[sys.executable,"-I","-B","-X","utf8",str(stage/"launch.py"),"verify","F01","--out",str(native),"--openssl",str(SSL),"--jobs","1"]
 v=subprocess.run(cmd,capture_output=True,text=True,check=True);print(v.stdout,flush=True);require(v.stdout.rstrip("\r\n")=="VERIFIED F01","Independent native verifier")
 require(json.loads((out/"deployed/cleanup.json").read_bytes())["errors"]==[],"loan cleanup errors")
 require(all((out/x).is_file() for x in ("completed.json","deployed/window-1.json","deployed/window-2.json","employee/signer-r1.json","employee/signer-r2.json","publication/r1.json","publication/r2.json","dayend/controller-r1.json","dayend/controller-r2.json","deposits-isolation/r1.json","deposits-isolation/r2.json","estate/F01/files.json","estate/F01/shutdown.json")),"incomplete outer business evidence")
 receipt["steps"].append("INDEPENDENT VERIFY F01")
 require([(v["window"],v["level"]) for v in receipt["indices"]]==[(1,"technical"),(1,"forms"),(2,"technical"),(2,"forms")],"missing live window indices")
 receipt.update(status="PASS",completed_sha256=sha(out/"completed.json"),windows={str(n):sha(out/"deployed"/f"window-{n}.json") for n in (1,2)},native_files_sha256=sha(native/"F01/files.json"),independent_verify=True,output=str(out))
finally:
 with (bridge/"runtime-receipt.json").open("x",encoding="utf8") as f:json.dump(receipt,f,ensure_ascii=False,indent=2)