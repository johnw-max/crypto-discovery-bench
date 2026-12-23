"""Guarded F01 supervisor for a trusted local Docker context on Windows/Linux/macOS.
No invocation until explicit reviewed source lock, repository and run parent are supplied.
"""
import argparse,sys,os,subprocess,uuid,json,time,hashlib,shutil,re,stat
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from local_engine import discover_engine,verify_engine,command_prefix,command_env,spawn_flags,free_gib,canonical_host_path,host_path_matches
from admission import finance_env
SRC=Path(__file__).resolve().parent
RUNNER=os.environ["BENCH_RUNTIME_IMAGE"]
NODE=os.environ["BENCH_NODE_IMAGE"]
PYTHON=os.environ["BENCH_PYTHON_IMAGE"]
OWNER="org.crypto-discovery-bench.finance"
STEPS=["READY F01 1","READY F01 2","VERIFIED F01","INDEPENDENT VERIFY F01"]
INDEX_KEYS=[(1,"technical"),(1,"forms"),(2,"technical"),(2,"forms")]
def need(v,m):
 if not v:raise ValueError(m)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def is_safe(p,folder=False):
 try:
  st=p.lstat()
  return p.resolve()==p and not stat.S_ISLNK(st.st_mode) and not getattr(st,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400) and (stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode))
 except OSError:return False
def write_new(p,v):
 with p.open("x",encoding="utf8") as f:json.dump(v,f,ensure_ascii=False,indent=2)
def source_stage(source,lock_sha):
 lock=SRC/"source-lock.json";need(is_safe(lock) and sha(lock)==lock_sha,"F01 candidate lock changed")
 manifest=json.loads(lock.read_bytes())["files"]
 for name,h in manifest.items():
  p=(SRC.parent/name if name in {"local_engine.py","runtime_preflight.py"} else SRC/name);need(p.is_relative_to(SRC.parent) and is_safe(p) and sha(p)==h,"changed/linked source "+name)
  dest=source/name;dest.parent.mkdir(parents=True,exist_ok=True)
  with dest.open("xb") as f:f.write(p.read_bytes())
  need(sha(dest)==h,"source copy changed")
 with (source/"source-lock.json").open("xb") as f:f.write(lock.read_bytes())
 need(set(x.relative_to(source).as_posix() for x in source.rglob("*") if x.is_file())==set(manifest)|{"source-lock.json"},"unexpected staged file")
 return lock_sha
def validate_runtime(data,log):
 need(data.get("status")=="PASS" and data.get("case")=="F01" and data.get("steps")==STEPS and data.get("independent_verify") is True,"runtime receipt incomplete")
 need([(v["window"],v["level"]) for v in data.get("indices",[])]==INDEX_KEYS and all(re.fullmatch("[0-9a-f]{64}",r["sha256"]) for r in data["indices"]),"missing live indices")
 need(set(data.get("windows",{}))=={"1","2"} and all(re.fullmatch("[0-9a-f]{64}",v) for v in data["windows"].values()),"missing business windows")
 observed=[line for line in log.splitlines() if line.startswith("READY F01") or line.startswith("VERIFIED F01")]
 need(observed==["READY F01 1","READY F01 2","VERIFIED F01","VERIFIED F01"],"unexpected actual transcript")
 return True
class Supervisor:
 def __init__(self,engine,config,token):
  self.engine=engine;self.config=config;self.token=token;self.prefix=command_prefix(engine,config)
 def cmd(self,*args,timeout=40):
  p=subprocess.run([*self.prefix,*args],capture_output=True,text=True,encoding="utf8",errors="replace",timeout=timeout,env=command_env(),**spawn_flags())
  return p
 def ok(self,p):
  need(p.returncode==0,p.stderr[-600:]);return p.stdout
 def inspect(self,kind,name,expected_id=None,missing=False):
  p=self.cmd(kind,"inspect",name)
  if p.returncode:
   need(missing and re.search(r"no such|not found",p.stderr,re.I),"unexpected inspect failure");return None
  rows=json.loads(p.stdout);need(len(rows)==1,"unexpected inspect response");r=rows[0]
  labels=r["Config"]["Labels"] if kind=="container" else r["Labels"]
  need(labels and labels.get(OWNER)==self.token and r["Name"].lstrip("/")==name,"not owned by this run")
  if expected_id is not None:need(r["Id"]==expected_id,"runner engine ID changed")
  return r
 def absent(self,token):
  labels="label="+OWNER+"="+token
  def ls(kind,fmt,all=False):
   args=[kind,"ls",*(["-a"] if all else []),"--no-trunc","--filter",labels,"--format",fmt]
   return self.ok(self.cmd(*args)).splitlines()
  return {"containers":ls("container","{{.ID}}",True),"networks":ls("network","{{.ID}}"),"images":ls("image","{{.ID}}",True),"volumes":self.ok(self.cmd("volume","ls","--filter",labels,"--format","{{.Name}}")).splitlines()}
def main():
 p=argparse.ArgumentParser();p.add_argument("--repository",required=True,type=Path);p.add_argument("--run-parent",required=True,type=Path);p.add_argument("--candidate-lock-sha256",required=True);a=p.parse_args()
 repo=canonical_host_path(a.repository);parent=canonical_host_path(a.run_parent);need(repo.is_dir() and parent.is_dir(),"existing reviewed repo and run parent required")
 initial=free_gib();need(initial>=(float(os.environ["BENCH_RESERVE_GIB"])+0.9),f"initial memory budget insufficient ({initial:.2f} GiB); no engine writes")
 engine=discover_engine();token="f01-"+uuid.uuid4().hex[:12];run=parent/("finance-"+token);run.mkdir()
 bridge=run/"bridge";bridge.mkdir()
 for n in ("requests","sealed","imports","readback"):(bridge/n).mkdir()
 private=run/("host-private-"+token);private.mkdir();source=run/"source";source.mkdir();cfg=run/"supervisor-config";cfg.mkdir();write_new(cfg/"config.json",{})
 for q in (run,bridge,private,source,cfg):canonical_host_path(q)
 lock=source_stage(source,a.candidate_lock_sha256);write_new(private/"engine.json",engine)
 host_token=private.name;name="qz-f01-linux-"+token;vol=name+"-work"
 c=Supervisor(engine,cfg,token);state={"status":"INCOMPLETE","run":name,"volume":vol,"candidate_lock_sha256":lock,"initial_free_gib":initial,"engine":{k:engine[k] for k in ("platform","daemon_os","daemon_arch","context")}}
 host=None;worker=None;cid=None;created=False;host_started=False;runtime=None
 hostlog=(run/"host-controller.log").open("xb");log=(run/"runtime.log").open("xb")
 try:
  verify_engine(engine)
  for image in (RUNNER,NODE,PYTHON):
   row=json.loads(c.ok(c.cmd("image","inspect",image)))[0]
   need(row["Id"]==image and row["Os"]=="linux" and row["Architecture"]=="amd64","missing/wrong cached image; never pull")
  need(free_gib()>=(float(os.environ["BENCH_RESERVE_GIB"])+0.9),"memory admission declined before creation")
  need(c.inspect("container",name,missing=True) is None and c.inspect("volume",vol,missing=True) is None,"resource name conflict")
  need(c.ok(c.cmd("volume","create","--label",OWNER+"="+token,vol)).rstrip("\r\n")==vol,"work volume creation")
  created=True;c.inspect("volume",vol)
  host=subprocess.Popen([sys.executable,"-I","-B",str(source/"host-controller.py"),str(bridge),str(private),str(repo)],stdout=hostlog,stderr=hostlog,env=finance_env(),**spawn_flags());host_started=True
  cmd=["create","--name",name,"--label",OWNER+"="+token,"--pull=never","--network","none","--ipc","none","--platform","linux/amd64","--memory=900m","--cpus=1.0","--pids-limit=256","--cap-drop=ALL","--security-opt=no-new-privileges=true","--no-healthcheck","--mount",f"type=volume,src={vol},dst=/work","--mount",f"type=bind,src={source},dst=/pilot,readonly","--mount",f"type=bind,src={bridge},dst=/bridge",*sum((["--env", key+"="+os.environ[key]] for key in ("BENCH_NODE_IMAGE","BENCH_PYTHON_IMAGE","BENCH_MANIFEST_SHA256") if key in os.environ), []),"--entrypoint","/usr/local/bin/python3",RUNNER,"-I","-B","-X","utf8","/pilot/run-linux-f01.py"]
  cid=c.ok(c.cmd(*cmd)).strip();need(re.fullmatch(r"[0-9a-f]{64}",cid),"invalid runner ID")
  row=c.inspect("container",name,cid);hc=row["HostConfig"];mounts={m["Destination"]:m for m in row["Mounts"]}
  need(row["Image"]==RUNNER and not row["State"]["Running"] and hc["NetworkMode"]=="none" and hc["IpcMode"]=="none" and not hc["Privileged"] and not hc["PortBindings"] and "ALL" in hc["CapDrop"] and hc["Memory"]==900*1024*1024,"unsafe actual runner config")
  need(set(mounts)=={"/work","/pilot","/bridge"} and mounts["/work"]["Type"]=="volume" and mounts["/work"]["Name"]==vol and mounts["/pilot"]["Type"]=="bind" and not mounts["/pilot"]["RW"] and mounts["/bridge"]["Type"]=="bind" and mounts["/bridge"]["RW"],"unexpected actual runner mounts")
  need(host_path_matches(mounts["/pilot"]["Source"],source,engine["platform"]) and host_path_matches(mounts["/bridge"]["Source"],bridge,engine["platform"]),"actual runner source bind changed")
  write_new(run/"runner-inspect.json",row)
  worker=subprocess.Popen([*c.prefix,"container","start","--attach",cid],stdout=log,stderr=log,env=command_env(),**spawn_flags())
  min_free=initial
  while worker.poll() is None:
   avail=free_gib();min_free=min(min_free,avail)
   if avail<float(os.environ["BENCH_RESERVE_GIB"]) or host.poll() is not None:
    state.update(guard="host memory floor or controller stopped",guard_free_gib=avail);c.inspect("container",name,cid);c.cmd("container","stop","--time","2",cid);break
   time.sleep(1)
  if worker.poll() is None:worker.wait(timeout=20)
  state.update(returncode=worker.returncode,min_free_gib=min_free)
  r=bridge/"runtime-receipt.json"
  if worker.returncode==0 and is_safe(r) and r.stat().st_size<=65536:
   data=r.read_bytes();runtime=json.loads(data);need(validate_runtime(runtime,(run/"runtime.log").read_text(encoding="utf8",errors="replace")),"runtime not accepted")
   with (run/"runtime-receipt.json").open("xb") as f:f.write(data)
   state["runtime_receipt_sha256"]=sha(run/"runtime-receipt.json");state["runtime_status"]="PASS"
 except Exception as exc:state["failure"]=str(exc)
 finally:
  try:
   owned=c.inspect("container",name,cid if cid and re.fullmatch(r"[0-9a-f]{64}",cid) else None,True)
   if owned:
    cid=owned["Id"];need(re.fullmatch(r"[0-9a-f]{64}",cid),"invalid cleanup runner ID");c.cmd("container","stop","--time","2",cid)
   stop=bridge/"STOP"
   if not stop.exists() and not stop.is_symlink():
    with stop.open("xb"):pass
   if host_started:
    host.wait(timeout=150);state["host_returncode"]=host.returncode;cleanup=private/"receipts/cleanup.json"
    if host.returncode==0 and is_safe(cleanup):
     result=json.loads(cleanup.read_bytes());need(result["status"]=="PASS" and not result["errors"] and not result["remaining"],"host cleanup incomplete");state["host_cleanup"]="PASS"
   if cid and c.inspect("container",name,cid,True):c.ok(c.cmd("container","rm",cid))
   outer=c.absent(token);actors=c.absent(host_token)
   state["actual_cleanup"]={"runner":outer,"actors":actors,"expected_evidence_volume":vol}
   if state.get("runtime_status")=="PASS" and state.get("host_cleanup")=="PASS" and created and not any(outer[k] for k in ("containers","networks","images")) and outer["volumes"]==[vol] and not any(actors.values()):
    c.inspect("volume",vol);state["status"]="PASS"
  except Exception as exc:state["cleanup_error"]=str(exc);state["status"]="INCOMPLETE"
  state["finished_at"]=time.time();write_new(run/"supervisor-receipt.json",state)
  hostlog.close();log.close()
  print(json.dumps({"run":str(run),"status":state["status"]},ensure_ascii=False),flush=True)
 if state["status"]!="PASS":raise SystemExit(2)
if __name__=="__main__":main()