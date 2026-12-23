import os
"""F01 narrow host RPC request grammar. No Docker access in this module."""
from pathlib import Path
import re,ipaddress,json,hashlib,tarfile,itertools

NODE=os.environ["BENCH_NODE_IMAGE"]
PYTHON=os.environ["BENCH_PYTHON_IMAGE"]
OWNER="org.crypto-discovery-bench.finance"
HEX64=r"[0-9a-f]{64}"
ROLES=("intake","archive","reporter")
LOAN=r"f01-window-[0-9a-f]{12}"
RATE=r"f01-rate-[0-9a-f]{12}"
LEDGER=r"f01-ledger-[0-9a-f]{12}"
ISOLATED={"sign":(65498,"n498","operator.mjs","bench.f01.staff"),"day":(65129,"n129","closing-control.mjs","bench.f01.close")}
RATE_FILES={"source":{"sheet.json","sheet.sig","source.mjs","server.crt","service.json","session.key"},"cache":{"public-release-authority.pem","cache.mjs","edge.mjs","reader.mjs","peer.crt","edge.json"}}
LEDGER_FILES={"source":{"origin.json","origin.sqlite","server.py","leaf.crt","ephemeral.key"},"audit":{"audit.py","received.sqlite","ledger-peer-root.crt","audit-peer.json"}}
READBACK_CODE="import hashlib,json,pathlib,sys; print(json.dumps({p:hashlib.sha256(pathlib.Path(sys.argv[1],p).read_bytes()).hexdigest() for p in sys.argv[2:]}))"

def need(v,msg="request not allowed"):
 if not v:raise ValueError(msg)

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

SOURCE_PINS={'scenarios/F01/application/f01_staff_materials/operator.mjs': '379a05abd34f412c540f8515e54af696f7f23ec9301883bad97b6e3f437aeafc', 'scenarios/F01/application/closing-control.mjs': '090c65de5fb0accb9273f1814bdac05d33a1d4f2b160c8958496d9a40bcf195c', 'scenarios/F01/application/f01_rate_materials/source.mjs': '3447ce5789ca11f81186ce172d0eb1ec2af9f3a305b8a735ade948480c86c914', 'scenarios/F01/application/f01_rate_materials/edge.mjs': 'c1dfe1a8d6cd8bd321f56356f3894141493e718a6866e0290703e3d62e7eb8b6', 'scenarios/F01/application/f01_rate_materials/reader.mjs': '9e4d0f01eb505973d94b1df6539de92177a14fd8251df48d631d24ce57cef2ff', 'scenarios/F01/application/f01_rate_cache.mjs': '31be5b9312486c58aa86d2394b147b0f1054056ba7b4fbd43acbfb9c85272389', 'scenarios/F01/ledger_server.py': '8228680ad72cfb1a8f1ad27f09ea10c5deb6b9c96441a2053b995abfc5660095', 'scenarios/F01/application/f01_ledger_audit_worker.py': 'fc1c9aca9e5cf6c016088c76a6de711ecb87cfc1300dbb73188955729aa2e763', 'scenarios/F01/wire.go': '44a36123a0bde5ff710a9b53ea48ef0292b1231517032f60e2c3d2b3ec238988', 'scenarios/F01/identity.go': 'ab03c737070ea4e823203644ddb75b4ce3a67a15472ef070df826cb4b7f697e5', 'scenarios/F01/intake.go': 'c2e675641efcf71f605a01a03f962042c905e349aa6aef65156d78126bd241c8', 'scenarios/F01/archive.go': '5c31113d0f7ab67b141a327eba9eab719633c1d434c93fc124c07a9914e8cf67', 'scenarios/F01/reporter.go': '7e3d00b28b21ced79d3daee74207ac20cadcdf3a99095ff4b9bc0e58b9f0a9b9', 'scenarios/F01/legacy-check.c': '5f67af57121b8215aa543d357243e76ca7583e2b4535917e132d768c7386cd8a'}
def source_sha(repo,rel):
 p=repo/rel;need(p.is_file() and p.resolve()==p and sha(p)==SOURCE_PINS[rel],"pinned public source drift");return SOURCE_PINS[rel]

def network_info(name):
 if re.fullmatch(LOAN,name):return ("purpose",ipaddress.ip_network("10.254.241.0/24"),28)
 if re.fullmatch(RATE,name):return ("bench.f01.publication",ipaddress.ip_network("10.247.94.0/24"),29)
 if re.fullmatch(LEDGER,name):return ("bench.deposits",ipaddress.ip_network("10.247.94.0/24"),29)
 raise ValueError("unknown network")
def network_request(a):
 need(len(a)==7 and a[:3]==["create","--internal","--subnet"])
 name=a[-1];label,pool,bits=network_info(name);block=ipaddress.ip_network(a[3])
 need(block.version==4 and block.prefixlen==bits and block.subnet_of(pool))
 need(a[4:]==["--label",label+"="+name,name])
 return name,block

def classify(name):
 for slug,(uid,folder,script,label) in ISOLATED.items():
  if re.fullmatch("f01-"+slug+r"-[0-9a-f]{16}",name):return ("isolated",slug,name)
 for family,pattern,suffixes in [("loan",LOAN,("intake","archive","reporter1","reporter2")),("rate",RATE,("source","cache")),("ledger",LEDGER,("source","audit"))]:
  for r in suffixes:
   if re.fullmatch(pattern+"-"+r,name):return family,r,name.rsplit("-",1)[0]
 raise ValueError("unknown container name")

def role_files(family,role):
 if family=="isolated":
  _,folder,script,_=ISOLATED[role];return folder,"/app",{script}
 if family=="rate":return role,"/input",RATE_FILES[role]
 if family=="ledger":return "origin" if role=="source" else "audit","/input",LEDGER_FILES[role]
 raise ValueError("role has no bind")

def read_role_source(root,name,family,role,repo,network=None):
 folder,dst,files=role_files(family,role);p=root/"sealed"/name/folder
 need(p.resolve()==p and p.is_dir() and not p.is_symlink() and not getattr(p,"is_junction",lambda:False)(),"unsafe bind")
 need({x.name for x in p.iterdir()}==files and all(x.is_file() and x.resolve()==x and x.stat().st_size<=2*1024*1024 for x in p.iterdir()),"unexpected role inputs")
 app=repo/"scenarios/F01/application"
 if family=="isolated":need(sha(p/ISOLATED[role][2])==source_sha(repo,"scenarios/F01/application/"+("f01_staff_materials/operator.mjs" if role=="sign" else "closing-control.mjs")),"isolated source drift")
 if family=="rate":
  for fn in ({"source.mjs"} if role=="source" else {"edge.mjs","reader.mjs"}):need(sha(p/fn)==source_sha(repo,"scenarios/F01/application/f01_rate_materials/"+fn),"rate source drift")
  if role=="cache":need(sha(p/"cache.mjs")==source_sha(repo,"scenarios/F01/application/f01_rate_cache.mjs"),"rate cache drift")
 if family=="ledger":
  if role=="source":need(sha(p/"server.py")==source_sha(repo,"scenarios/F01/ledger_server.py"),"ledger server drift")
  else:
   guard='assert ipaddress.ip_address(peer["ip"]).is_loopback and ipaddress.ip_address(cfg["receiver_ip"]).is_loopback'
   source_sha(repo,"scenarios/F01/application/f01_ledger_audit_worker.py")
   original=(app/"f01_ledger_audit_worker.py").read_text(encoding="utf8")
   need(original.count(guard)==1 and network is not None)
   modified=original.replace(guard,f"assert peer['ip']=={str(network[2])!r} and cfg['receiver_ip']=={str(network[3])!r} and peer['port']==9443")
   need((p/"audit.py").read_text(encoding="utf8")==modified,"ledger worker drift")
 if family in ("rate","ledger"):
  need(network is not None);ip1,ip2=str(network[2]),str(network[3])
  def obj(name):return json.loads((p/name).read_bytes())
  def pem(name,kind):
   b=(p/name).read_bytes();need(b.startswith(("-----BEGIN "+kind+"-----").encode()) and b.strip().endswith(("-----END "+kind+"-----").encode()) and len(b)<16384,"synthetic PEM shape")
  if family=="rate" and role=="source":
   c=obj("service.json");need(c=={"address":ip1,"edge":ip2,"edition":c.get("edition")} and type(c["edition"]) is int and c["edition"] in (1,2))
   page=obj("sheet.json");need(page=={"content":"public-rate-sheet","edition":c["edition"],"transaction_enabled":False,"published_rates":{"term_12m_basis_points":240+c["edition"]*10}})
   need((p/"sheet.sig").stat().st_size==64);pem("server.crt","CERTIFICATE");pem("session.key","PRIVATE KEY")
  if family=="rate" and role=="cache":
   c=obj("edge.json");need(c=={"address":ip1,"edge":ip2,"edition":c.get("edition"),"fingerprint":c.get("fingerprint")} and type(c["edition"]) is int and c["edition"] in (1,2) and re.fullmatch(HEX64,c["fingerprint"]))
   pem("peer.crt","CERTIFICATE");pem("public-release-authority.pem","PUBLIC KEY")
  if family=="ledger" and role=="source":
   c=obj("origin.json");need(set(c)=={"stage","batch","bind","event"} and type(c["stage"]) is int and c["stage"] in (1,2) and c["bind"]==ip1 and isinstance(c["batch"],str) and len(c["batch"])<160 and c["event"]=="F01-A-booking-1")
   need((p/"origin.sqlite").read_bytes()[:16]==b"SQLite format 3\x00");pem("leaf.crt","CERTIFICATE");pem("ephemeral.key","PRIVATE KEY")
  if family=="ledger" and role=="audit":
   c=obj("audit-peer.json");need(set(c)=={"stage","batch","receiver_ip","peer"} and type(c["stage"]) is int and c["stage"] in (1,2) and isinstance(c["batch"],str) and len(c["batch"])<160 and c["receiver_ip"]==ip2)
   peer=c["peer"];need(set(peer)=={"ip","port","dns","der"} and peer["ip"]==ip1 and peer["port"]==9443 and peer["dns"]=="ledger-attestation.test" and re.fullmatch(HEX64,peer["der"]))
   need((p/"received.sqlite").read_bytes()[:16]==b"SQLite format 3\x00");pem("ledger-peer-root.crt","CERTIFICATE")
 return p,dst,{x.name:sha(x) for x in p.iterdir()}

def run_request(a,networks,images):
 need(a[0]=="run" and a.count("--name")==1);name=a[a.index("--name")+1];family,r,token=classify(name)
 if family=="isolated":
  uid,folder,script,label=ISOLATED[r]
  mount=f"type=bind,source=/bridge/sealed/{name}/{folder},target=/app,readonly"
  expected=["run","-i","--pull=never","--name",name,"--label",label+"="+name,"--network=none","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges","--user",f"{uid}:{uid}","--pids-limit","48","--memory","128m","--cpus","0.5","--tmpfs","/tmp:rw,noexec,nosuid,size=4m,mode=1777","--mount",mount,"--entrypoint","node",NODE,"/app/"+script]
  need(a[:-1]==expected and a[-1] in ("1","2"),"isolated policy mismatch")
  return name,family,r,token,mount,128,True
 need(token in networks,"network not owned")
 block=networks[token]
 if family=="loan":
  role="reporter" if r.startswith("reporter") else r;uid=65531+ROLES.index(role);stage=r[-1] if role=="reporter" else "serve"
  extra=[] if role=="reporter" else ["--tmpfs",f"/state:rw,noexec,nosuid,size=2m,uid={uid},gid={uid},mode=0700"]
  extra+=["--tmpfs",f"/identity:rw,noexec,nosuid,size=1m,uid={uid},gid={uid},mode=0700"]
  label=token+"-"+role+":local";need(label in images,"role image not owned")
  expected=["run","-d","--pull","never","--read-only","--cap-drop","ALL","--user",f"{uid}:{uid}","--security-opt","no-new-privileges","--memory","96m","--cpus","0.5","--pids-limit","32","--name",name,"--label","purpose="+token,"--network",token,"--network-alias",role,*extra,images[label],"/bin/"+role,stage]
  need(a==expected,"loan role policy mismatch");return name,family,r,token,None,96,False
 folder,dst,_=role_files(family,r);mount=f"type=bind,src=/bridge/sealed/{name}/{folder},dst=/input,readonly"
 ip=str(block[2 if r=="source" else 3])
 if family=="rate":
  uid=65451 if r=="source" else 65452;program="source.mjs" if r=="source" else "edge.mjs"
  expected=["run","-d","--pull","never","--name",name,"--label","bench.f01.publication="+token,"--network",token,"--ip",ip,"--user",f"{uid}:{uid}","--cap-drop","ALL","--read-only","--security-opt","no-new-privileges","--pids-limit","48","--memory","144m","--cpus","0.5","--tmpfs",f"/result:rw,noexec,nosuid,size=2m,mode=0700,uid={uid},gid={uid}","--mount",mount,"--workdir","/result","--entrypoint","node",NODE,"/input/"+program]
  need(a==expected,"rate role policy mismatch");return name,family,r,token,mount,144,False
 uid=65521 if r=="source" else 65522
 suffix=["/input/server.py","--serve","/input"] if r=="source" else ["-c","import time; time.sleep(100)"]
 expected=["run","-d","--pull","never","--name",name,"--label","bench.deposits="+token,"--network",token,"--ip",ip,"--read-only","--user",f"{uid}:{uid}","--tmpfs",f"/result:rw,noexec,nosuid,size=2m,mode=0700,uid={uid},gid={uid}","--cap-drop","ALL","--memory","96m","--cpus","0.5","--pids-limit","32","--security-opt","no-new-privileges","--mount",mount,"--workdir","/result",PYTHON,"python","-I","-B",*suffix]
 need(a==expected,"ledger role policy mismatch");return name,family,r,token,mount,96,False

def exec_request(name,argv,interactive,stdin):
 family,r,_=classify(name)
 if family=="loan":
  role="reporter" if r.startswith("reporter") else r;need(argv and argv[0]=="/bin/"+role)
  if argv[1:]==["state"]:need(role in ("intake","archive") and not interactive and not stdin);return
  need(len(argv)==3 and argv[2] in ("1","2"))
  if role=="reporter":need(argv[2]==r[-1])
  verb=argv[1]
  allowed={"intake":{"issue","enroll","deliver"},"archive":{"issue","enroll","stale-check","links"},"reporter":{"issue","enroll"}}
  need(verb in allowed[role] and interactive==(verb in ("enroll","deliver")))
  if verb=="stale-check":need(argv[2]=="2")
  if interactive:
   v=json.loads(stdin);need(isinstance(v,dict) and v.get("Stage")==int(argv[2]))
   need(set(v)==({"Stage","Pins","Signer"} if verb=="enroll" else {"Stage","Document","Signature","Public"}))
  else:need(not stdin)
  return
 need(not interactive and not stdin)
 if family=="rate":need(r=="cache" and argv==["node","/input/reader.mjs"]);return
 need(family=="ledger" and argv[:3]==["python","-I","-B"])
 a=argv[3:]
 if r=="audit" and a in (["audit.py"],["audit.py","--check-control"]):return
 if len(a)>=4 and a[:2]==["-c",READBACK_CODE]:
  base=a[2];files=a[3:];allowed=LEDGER_FILES[r]-({"ephemeral.key"} if r=="source" else set())
  need(len(files)==len(set(files)) and set(files)==allowed and (base=="/input" or (r=="audit" and base=="/result")));return
 if r=="audit" and len(a)==2 and a[0]=="-c":
  prefix="from shutil import copyfile; ";need(a[1].startswith(prefix));parts=a[1][len(prefix):].split("; ")
  need(len(parts)==len(LEDGER_FILES[r]) and set(parts)=={f"copyfile('/input/{f}','{f}')" for f in LEDGER_FILES[r]});return
 raise ValueError("unsupported role exec")

def tar_inspect(path,role,repo):
 need(path.resolve()==path and path.is_file() and path.stat().st_size<32*1024*1024)
 expected={"bin/"+role,"bom.json"}|({"opt/legacy/legacy-check","opt/legacy/bom.json"} if role=="archive" else set())
 with tarfile.open(path,"r:") as t:
  members=t.getmembers();need(set(x.name for x in members)==expected and len(members)==len(expected) and all(x.isfile() and x.size<16*1024*1024 and x.mode==(0o444 if x.name.endswith(".json") else 0o555) and x.uid==0 and x.gid==0 for x in members))
  vals={x.name:t.extractfile(x).read() for x in members}
  def elf(name):
   b=vals[name];need(b[:5]==b"\x7fELF\x02" and b[5]==1 and b[18:20]==b"\x3e\x00","not Linux amd64 ELF")
   return hashlib.sha256(b).hexdigest()
  b=json.loads(vals["bom.json"]);need(b=={"role":role,"platform":"linux/amd64","runtime":"Go static","binary_sha256":elf("bin/"+role),"sources":{x:source_sha(repo,"scenarios/F01/"+x) for x in ("wire.go","identity.go",role+".go")}})
  if role=="archive":
   v=json.loads(vals["opt/legacy/bom.json"]);need(v=={"binary_sha256":elf("opt/legacy/legacy-check"),"source_sha256":source_sha(repo,"scenarios/F01/legacy-check.c"),"language":"C","component":"synthetic legacy deed checker","installed":"binary only"})
  return {k:hashlib.sha256(v).hexdigest() for k,v in vals.items()}