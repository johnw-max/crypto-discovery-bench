"""F01 strict local carrier. A private host copy separates approved files from the bridge."""
import sys,os,json,time,uuid,threading,subprocess,shutil,re,stat
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from policy import *
from local_engine import verify_engine,command_prefix,command_env,spawn_flags,free_gib,host_path_matches
def safe_path(p,directory=False):
 try:
  st=p.lstat()
  if getattr(st,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400):return False
  return p.resolve()==p and not stat.S_ISLNK(st.st_mode) and not getattr(p,"is_junction",lambda:False)() and (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
 except OSError:return False
def raw_atomic(p,b):
 need(safe_path(p.parent,True) and not p.exists() and not p.is_symlink(),"unsafe or duplicate output")
 t=p.with_suffix(".tmp");need(not t.exists() and not t.is_symlink(),"unsafe temp")
 with t.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 if os.name=="nt":t.rename(p)  # Windows rename refuses an existing target.
 else:os.link(t,p);t.unlink()
def atomic(p,v):raw_atomic(p,json.dumps(v,ensure_ascii=False).encode("utf8"))
class Control:
 def __init__(self,bridge,private,engine,repository):
  self.bridge=bridge;self.private=private;self.token=private.name;self.engine=engine;self.repo=repository
  self.config=private/"config";self.receipts=private/"receipts";self.install=private/"approved-inputs"
  for d in (self.config,self.receipts,self.install):d.mkdir()
  (self.config/"config.json").write_text("{}",encoding="ascii")
  self.containers={};self.networks={};self.network_ids={};self.images={};self.streams=[]
 def cli(self,args):return [*command_prefix(self.engine,self.config),*args]
 def cmd(self,args,stdin=b"",timeout=55):
  p=subprocess.run(self.cli(args),input=stdin,capture_output=True,timeout=timeout,env=command_env(),**spawn_flags())
  return {"code":p.returncode,"out":p.stdout.decode("utf8","replace"),"err":p.stderr.decode("utf8","replace")}
 def checked(self,p):need(p["code"]==0,p["err"][-1000:]);return p
 def identify(self,kind,ident):
  data={"container":self.containers,"network":self.network_ids,"image":self.images}[kind]
  hits=[k for k,v in data.items() if ident in (k,v)];need(len(hits)==1,"resource not owned");return hits[0]
 def inspect(self,kind,name,missing=False):
  r=self.cmd([kind,"inspect",name])
  if r["code"]:
   need(missing and re.search(r"no such|not found",r["err"],re.I),"inspect failed")
   return r
  row=json.loads(r["out"]);need(len(row)==1)
  row=row[0];labels=(row["Config"]["Labels"] if kind in ("container","image") else row["Labels"])
  need(labels and labels.get(OWNER)==self.token,"resource owner mismatch")
  if kind!="image":need(row["Name"].lstrip("/")==name,"name mismatch")
  expected={"container":self.containers,"network":self.network_ids,"image":self.images}[kind].get(name,name)
  if expected!=name:need(row["Id"]==expected,"engine ID mismatch")
  return r
 def private_copy(self,source,dest,hashes):
  dest.mkdir(parents=True)
  for filename,h in hashes.items():
   p=source/filename;need(safe_path(p) and sha(p)==h,"staging changed")
   target=dest/filename
   with target.open("xb") as f:f.write(p.read_bytes())
   need(sha(target)==h,"private copy drift")
  need({x.name for x in dest.iterdir()}==set(hashes));return dest
 def admission(self,mem,name):
  current=free_gib();reserve=float(os.environ["BENCH_RESERVE_GIB"])+0.15+mem/1024
  atomic(self.receipts/(name+".admission.json"),{"free_gib":current,"required_gib":reserve,"allowed":current>=reserve})
  need(current>=reserve,"insufficient reserved host memory")
 def prepare_run(self,a):
  name,family,role,token,mount,mem,interactive=run_request(a,self.networks,self.images)
  need(name not in self.containers,"duplicate role")
  command=list(a)
  if mount:
   src,dst,hashes=read_role_source(self.bridge,name,family,role,self.repo,self.networks.get(token))
   bind=self.private_copy(src,self.install/name/src.name,hashes)
   mapped=mount.replace("/bridge/sealed/"+name+"/"+src.name,str(bind))
   command[command.index(mount)]=mapped
   atomic(self.receipts/(name+".source.json"),{"role":role,"source_sha256":hashes,"private_bind":str(bind)})
  command[2:2]=["--label",OWNER+"="+self.token,"--ipc=none","--platform","linux/amd64","--no-healthcheck"]
  self.admission(mem,name)
  old=self.cmd(["container","inspect",name]);need(old["code"] and re.search(r"no such|not found",old["err"],re.I),"role name already used")
  self.containers[name]=name  # cleanup even if create partly succeeds
  return command,name,interactive
 def verify_run(self,name):
  r=self.inspect("container",name);x=json.loads(r["out"])[0];self.containers[name]=x["Id"]
  cfg=x["HostConfig"];need(cfg["ReadonlyRootfs"] and not cfg["PortBindings"] and not cfg["Privileged"] and "ALL" in cfg["CapDrop"],"unsafe actual role")
  family,role,token=classify(name)
  need(cfg["NetworkMode"]==("none" if family=="isolated" else token) and cfg.get("IpcMode")=="none","wrong network or IPC")
  mounts=[m for m in x["Mounts"] if m["Type"]=="bind"]
  expected_uid=65531+ROLES.index("reporter" if role.startswith("reporter") else role) if family=="loan" else ISOLATED[role][0] if family=="isolated" else (65451 if role=="source" else 65452) if family=="rate" else (65521 if role=="source" else 65522)
  expected_mem=96 if family in ("loan","ledger") else 128 if family=="isolated" else 144
  need(x["Config"]["User"]==f"{expected_uid}:{expected_uid}" and cfg["Memory"]==expected_mem*1024*1024 and cfg["PidsLimit"]==(32 if family in ("loan","ledger") else 48),"actual resource or uid mismatch")
  if family=="loan":need(not mounts and x["Image"]==self.images[token+"-"+("reporter" if role.startswith("reporter") else role)+":local"],"loan runtime image/mount")
  else:
   folder,dst,_=role_files(family,role);need(len(mounts)==1 and mounts[0]["Destination"]==dst and not mounts[0]["RW"],"role bind mismatch")
   # Engine may normalize Windows drive into Linux VM mount prefix. Require exact private path suffix, not merely role name.
   expected=self.install/name/folder
   need(host_path_matches(mounts[0]["Source"],expected,self.engine["platform"]),"wrong actual private bind")
   need(x["Image"]==(PYTHON if family=="ledger" else NODE),"wrong role image")
  suffix=".running.inspect.json" if x["State"]["Running"] else ".created.inspect.json"
  atomic(self.receipts/(name+suffix),x);return r
 def import_role(self,a,d):
  need(len(a)==5 and a[:3]==["import","--platform","linux/amd64"])
  tag=a[4];match=re.fullmatch("("+LOAN+")-(intake|archive|reporter):local",tag);need(match and tag not in self.images,"unapproved role image")
  need(a[3]=="/bridge/imports/"+d.name+".tar")
  src=self.bridge/"imports"/(d.name+".tar");need(safe_path(src))
  approved=self.install/(d.name+".tar");values=tar_inspect(src,match[2],self.repo)
  with approved.open("xb") as f:f.write(src.read_bytes())
  need(tar_inspect(approved,match[2],self.repo)==values,"tar changed")
  old=self.cmd(["image","inspect",tag]);need(old["code"] and re.search(r"no such|not found",old["err"],re.I),"tag already exists")
  self.images[tag]=tag
  p=self.cmd(["import","--platform","linux/amd64","--change","LABEL "+OWNER+"="+self.token,str(approved),tag])
  if p["code"]==0:
   ident=p["out"].strip();need(re.fullmatch(r"sha256:"+HEX64,ident),"wrong image ID")
   self.images[tag]=ident;r=self.inspect("image",tag);row=json.loads(r["out"])[0]
   need(row["Id"]==ident and row["Os"]=="linux" and row["Architecture"]=="amd64","wrong imported image")
   atomic(self.receipts/(d.name+".import.json"),{"tag":tag,"image":ident,"tar_sha256":sha(approved),"payload_sha256":values})
  return p
 def gate_request(self,d):
  need(safe_path(d,True) and not (d/"result.json").exists() and not (d/"result.json").is_symlink() and not (d/"result.tmp").exists() and not (d/"result.tmp").is_symlink(),"pre-existing request response")
  need(not any(x.name.startswith(("out-","err-")) for x in d.iterdir()),"pre-existing response stream")
 def request(self,a,d):
  self.gate_request(d)
  need(type(a) is list and 1<=len(a)<=128 and all(type(x) is str and 0<len(x)<4096 for x in a))
  if a[0]=="import":return self.import_role(a,d)
  if a[0]=="run":
   command,name,interactive=self.prepare_run(a);need(not interactive)
   p=self.cmd(["create",*command[2:]])
   if p["code"]!=0:return p
   ident=p["out"].strip();need(re.fullmatch(HEX64,ident));self.verify_run(name);need(self.containers[name]==ident,"engine returned different container ID")
   started=self.cmd(["container","start",ident]);need(started["code"]==0,"actor start failed")
   self.verify_run(name);need(self.containers[name]==ident,"actor identity changed");return p
  if len(a)>=2 and a[:2]==["network","create"]:
   name,block=network_request(a[1:]);need(name not in self.networks)
   old=self.cmd(["network","inspect",name]);need(old["code"] and re.search(r"no such|not found",old["err"],re.I))
   self.networks[name]=block;self.network_ids[name]=name
   p=self.cmd([*a[:-1],"--label",OWNER+"="+self.token,a[-1]])
   if p["code"]==0:
    ident=p["out"].strip();need(re.fullmatch(HEX64,ident));self.network_ids[name]=ident
    x=json.loads(self.inspect("network",name)["out"])[0]
    need(x["Internal"] and x["Driver"]=="bridge" and not x["Containers"] and not x["EnableIPv6"] and str(block) in [v["Subnet"] for v in x["IPAM"]["Config"]],"actual network isolation")
    atomic(self.receipts/(name+".network.json"),x)
   return p
  if a[:2]==["image","inspect"]:
   need(len(a) in (3,5) and (len(a)==3 or a[3:]==["--format","{{.Id}}"]))
   if a[2] in (NODE,PYTHON):return self.cmd(a)
   name=self.identify("image",a[2]);self.inspect("image",name);return self.cmd([*a[:2],self.images[name],*a[3:]])
  if a[0]=="inspect" or a[:2] in (["container","inspect"],["network","inspect"]):
   kind="network" if a[0]=="network" else "container";need(len(a)==(2 if a[0]=="inspect" else 3));name=self.identify(kind,a[-1]);return self.inspect(kind,name)
  if a[0]=="exec":
   interactive=len(a)>1 and a[1]=="-i";index=2 if interactive else 1;need(len(a)>index+1)
   name=self.identify("container",a[index])
   f=d/"stdin.bin";stdin=f.read_bytes() if f.exists() and safe_path(f) else b"";need(len(stdin)<=1048576 and (bool(stdin)==interactive))
   exec_request(name,a[index+1:],interactive,stdin);self.inspect("container",name);return self.cmd([*a[:index],self.containers[name],*a[index+1:]],stdin)
  if a[0] in ("logs","wait"):
   need(len(a)==2);name=self.identify("container",a[1]);self.inspect("container",name);return self.cmd([a[0],self.containers[name]])
  if a[0]=="cp":
   need(len(a)==3 and a[2]=="/bridge/readback/"+d.name+".bin");ident,path=a[1].split(":",1);name=self.identify("container",ident)
   family,r,_=classify(name);need(family=="loan")
   role="reporter" if r.startswith("reporter") else r
   allowed={"/bin/"+role,"/bom.json"}|({"/opt/legacy/legacy-check","/opt/legacy/bom.json"} if role=="archive" else set());need(path in allowed);self.inspect("container",name)
   dest=self.private/(d.name+".readback");need(not dest.exists())
   p=self.cmd(["cp",self.containers[name]+":"+path,str(dest)])
   if p["code"]==0:
    need(safe_path(dest) and dest.stat().st_size<16*1024*1024);target=self.bridge/"readback"/(d.name+".bin");need(not target.exists())
    with target.open("xb") as f:f.write(dest.read_bytes())
    atomic(self.receipts/(d.name+".readback.json"),{"role":name,"path":path,"sha256":sha(dest)})
   return p
  if a[:2] in (["ps","-a"],["network","ls"]):
   kind="container" if a[0]=="ps" else "network";allow=(["--no-trunc"] if len(a)>2 and a[2]=="--no-trunc" else [])
   tail=a[2+len(allow):];need(len(tail)==4 and tail[0]=="--filter" and tail[2]=="--format")
   label=tail[1];fmt=tail[3]
   allowed=set()
   for name in self.containers:
    family,r,token=classify(name)
    labelkey=ISOLATED[r][3] if family=="isolated" else "purpose" if family=="loan" else "bench.f01.publication" if family=="rate" else "bench.deposits"
    allowed.add("label="+labelkey+"="+token)
   for name in self.networks:allowed.add("label="+network_info(name)[0]+"="+name)
   need(label in allowed and fmt in ({"{{.Names}}","{{.ID}} {{.Names}}"} if kind=="container" else {"{{.Name}}","{{.ID}}"}))
   return self.cmd([*a[:2],*allow,"--filter","label="+OWNER+"="+self.token,*tail])
  if a[:2]==["rm","-f"]:
   need(len(a)==3);name=self.identify("container",a[-1]);self.inspect("container",name);return self.cmd(["rm","-f",self.containers[name]])
  if a[:2] in (["network","rm"],["image","rm"]):
   need(len(a)==3);kind=a[0];name=self.identify(kind,a[-1]);self.inspect(kind,name);ident=(self.network_ids if kind=="network" else self.images)[name];return self.cmd([kind,"rm",ident])
  raise ValueError("unsupported F01 request")
 def stream(self,a,d):
  self.gate_request(d)
  cmd,name,interactive=self.prepare_run(a);need(interactive)
  created=self.checked(self.cmd(["create",*cmd[1:]]));ident=created["out"].strip();need(re.fullmatch(HEX64,ident));self.verify_run(name);need(self.containers[name]==ident,"interactive actor identity mismatch")
  p=subprocess.Popen(self.cli(["container","start","--attach","--interactive",ident]),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=command_env(),**spawn_flags())
  def writer():
   n=0
   try:
    while p.poll() is None:
     f=d/f"in-{n:08d}.bin"
     if f.exists():
      try:
       if not safe_path(f):raise ValueError("unsafe stdin")
       before=f.stat();b=f.read_bytes();after=f.stat();need(before.st_size==len(b)==after.st_size and before.st_mtime_ns==after.st_mtime_ns,"unstable stdin")
      except (PermissionError,FileNotFoundError):time.sleep(.02);continue
      need(len(b)<=1048576 and b.endswith(b"\n"));json.loads(b);p.stdin.write(b);p.stdin.flush();n+=1
     elif (d/"eof").exists() or (d/"eof").is_symlink():
      eof=d/"eof";need(safe_path(eof) and eof.stat().st_size==0,"unsafe EOF marker");p.stdin.close();return
     else:time.sleep(.02)
   except Exception as e:print("F01 stream input failure",name,type(e).__name__,flush=True);p.kill()
  def reader(stream,kind):
   try:
    for i,b in enumerate(iter(stream.readline,b"")):
     need(len(b)<=1048576)
     if kind=="out" and i==0:self.verify_run(name)
     f=d/f"{kind}-{i:08d}.bin";raw_atomic(f,b)
   except Exception as e:print("F01 stream output failure",name,str(e)[:300],flush=True);p.kill()
  ts=[threading.Thread(target=writer,daemon=True),threading.Thread(target=reader,args=(p.stdout,"out"),daemon=True),threading.Thread(target=reader,args=(p.stderr,"err"),daemon=True)]
  for t in ts:t.start()
  self.streams.append((p,ts,d))
  def finish():
   code=p.wait()
   for t in ts[1:]:t.join()
   atomic(d/"result.json",{"code":code})
  threading.Thread(target=finish,daemon=True).start()
 def cleanup(self):
  errors=[];remaining=[]
  for kind,items in (("container",self.containers),("network",self.network_ids),("image",self.images)):
   for name in reversed(list(items)):
    try:
     p=self.inspect(kind,name,True)
     if p["code"]==0:
      actual=json.loads(p["out"])[0]["Id"];need(re.fullmatch(r"(?:sha256:)?"+HEX64,actual),"cleanup engine ID unavailable")
      self.checked(self.cmd([kind,"rm",*(["--force"] if kind=="container" else []),actual]))
     if self.inspect(kind,name,True)["code"]==0:remaining.append([kind,name])
    except Exception as e:errors.append([kind,name,str(e)])
  for p,ts,d in self.streams:
   if p.poll() is None:errors.append(["stream",d.name,"still running"])
  # Independently discover any resources carrying this exact run owner label; never delete unknown objects.
  for kind,fmt in (("container","{{.ID}} {{.Names}}"),("network","{{.ID}}"),("image","{{.ID}}")):
   args=[kind,"ls",*(["-a"] if kind in ("container","image") else []),"--no-trunc","--filter","label="+OWNER+"="+self.token,"--format",fmt]
   probe=self.cmd(args)
   if probe["code"]:errors.append([kind,"discovery",probe["err"][:400]])
   elif probe["out"].strip():remaining.append([kind,"owned-discovery",probe["out"].strip()])
  if not errors and not remaining:
   for name in self.containers:
    family,r,token=classify(name)
    key="session.key" if family=="rate" and r=="source" else "ephemeral.key" if family=="ledger" and r=="source" else None
    if key:
     folder,_,_=role_files(family,r)
     for base in (self.install,self.bridge/"sealed"):
      path=base/name/folder/key
      try:
       if path.exists():need(safe_path(path) and path.is_relative_to(base),"unsafe synthetic key cleanup");path.unlink()
      except Exception as e:errors.append(["synthetic-key",name,str(e)])
  atomic(self.receipts/"cleanup.json",{"errors":errors,"remaining":remaining,"status":"PASS" if not errors and not remaining else "FAIL"})
  return not errors and not remaining
def main():
 need(len(sys.argv)==4,"usage: host-controller.py BRIDGE PRIVATE REVIEWED_REPOSITORY")
 bridge=Path(sys.argv[1]).resolve(strict=True);private=Path(sys.argv[2]).resolve(strict=True);repo=Path(sys.argv[3]).resolve(strict=True)
 need(safe_path(bridge,True) and safe_path(private,True) and not private.is_relative_to(bridge) and not bridge.is_relative_to(private),"bridge/private must be strictly separated")
 engine_path=private/"engine.json";need(safe_path(engine_path),"missing private engine receipt");engine=verify_engine(json.loads(engine_path.read_bytes()))
 need(safe_path(repo,True) and not repo.is_relative_to(bridge),"invalid reviewed source repository")
 for rel in SOURCE_PINS:source_sha(repo,rel)
 c=Control(bridge,private,engine,repo);seen=set()
 try:
  while not (bridge/"STOP").exists():
   requests=bridge/"requests";need(safe_path(requests,True))
   for d in requests.iterdir():
    if d.name in seen or not re.fullmatch(r"[0-9a-f]{32}",d.name) or not safe_path(d,True) or not safe_path(d/"request.json"):continue
    seen.add(d.name)
    try:
     f=d/"request.json";need(f.stat().st_size<=131072);a=json.loads(f.read_bytes())
     if isinstance(a,list) and a[:2]==["run","-i"]:c.stream(a,d)
     else:atomic(d/"result.json",c.request(a,d))
    except Exception as e:atomic(d/"result.json",{"code":125,"out":"","err":str(e)[:500]})
   time.sleep(.025)
 finally:
  if not c.cleanup():raise SystemExit(3)
if __name__=="__main__":main()