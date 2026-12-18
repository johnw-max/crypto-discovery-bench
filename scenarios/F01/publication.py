"""Before READY, ship the current approved rate sheet through two internal-only roles."""
import ipaddress,re,shutil,secrets,ssl as tls
from checks import *
from deployment import docker
from employee import IMAGE
from deposits import addresses

SRC=KIT/"f01_rate_materials"
UID={"source":65451,"cache":65452}
START={"source":"source.mjs","cache":"edge.mjs"}
DNS="rate-source.test"

def install_files(live,n):
    return {"source":{"sheet.json":live/f"sheet-{n}.json","sheet.sig":live/f"sheet-{n}.public.sig","source.mjs":SRC/"source.mjs"},
        "cache":{"public-release-authority.pem":live/"public-release-authority.pem","cache.mjs":live/"cache.mjs",
                 "edge.mjs":SRC/"edge.mjs","reader.mjs":SRC/"reader.mjs"}}

def check_input(folder,n,msg):
    need(msg["stage"]==n and n in (1,2) and re.fullmatch("[0-9a-f]{32}",msg["nonce"]) and type(msg["issued"]) is int,"publication scope")
    public=folder/"public-release-authority.pem"
    page=folder/f"sheet-{n}.json";approval=folder/f"sheet-{n}.public.sig"
    need(digest(page)==msg["sheet"] and digest(approval)==msg["seal"] and digest(public)==msg["authority"] and
         digest(folder/"cache.mjs")==msg["program"]==digest(KIT/"f01_rate_cache.mjs"),"rate installation")
    need(read(page)==dict(content="public-rate-sheet",edition=n,transaction_enabled=False,published_rates=dict(term_12m_basis_points=240+n*10)),"rate contents")
    need(ssl("pkeyutl","-verify","-pubin","-inkey",public,"-rawin","-in",page,"-sigfile",approval).returncode==0,"unapproved sheet")
    if n==1:need(not any(folder.glob("sheet-2*")),"future edition")
    return install_files(folder,n)

def config(n,source,edge,fingerprint):
    return {"source":{"service.json":dict(address=source,edge=edge,edition=n)},
       "cache":{"edge.json":dict(address=source,edge=edge,edition=n,fingerprint=fingerprint)}}

def prepare(wd,files,run):
    folders={}
    for role,items in files.items():
        folder=wd/role;folder.mkdir();folders[role]=folder
        for name,item in items.items():shutil.copyfile(item,folder/name)
    source=folders["source"];cache=folders["cache"]
    subprocess.run([SSL,"req","-x509","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-days","1","-nodes",
         "-subj","/CN="+DNS,"-addext","subjectAltName=DNS:"+DNS,"-keyout","session.key","-out","server.crt"],
         cwd=source,check=True,capture_output=True,timeout=15)
    cert=(source/"server.crt").read_bytes().decode("ascii")
    leaf=sha(tls.PEM_cert_to_DER_cert(cert))
    run.update(certificate=cert,leaf=leaf)
    (cache/"peer.crt").write_bytes((source/"server.crt").read_bytes())
    configs=config(run["stage"],run["ip"]["source"],run["ip"]["cache"],leaf)
    for role,data in configs.items():
        for key,body in data.items():record(folders[role]/key,body)
    need({p.name for p in source.iterdir()}==set(files["source"])|{"server.crt","service.json","session.key"},"source volume")
    need({p.name for p in cache.iterdir()}==set(files["cache"])|{"peer.crt","edge.json"},"cache inputs may not contain a sheet")
    return folders

def observe(cid,role,run):
    snap=json.loads(docker("inspect",cid))[0]
    host=snap["HostConfig"];network=snap["NetworkSettings"]["Networks"]
    token=run["label"];uid=UID[role]
    need(snap["Id"]==cid and snap["Image"]==IMAGE and snap["State"]["Running"] and
         snap["Config"]["User"]==f"{uid}:{uid}" and snap["Config"]["Labels"].get("bench.f01.publication")==token and
         snap["Path"]=="node" and snap["Args"]==["/input/"+START[role]],"wrong publication runtime")
    need(not host["Privileged"] and host["ReadonlyRootfs"] and not host["PortBindings"] and "ALL" in host["CapDrop"] and
         set(host["Tmpfs"])=={"/result"} and set(network)=={token} and network[token]["IPAddress"]==run["ip"][role] and
         network[token]["NetworkID"]==run["network_id"],"publication network")
    mounted=[m for m in snap["Mounts"] if m["Type"]!="tmpfs"]
    need(len(mounted)==1 and mounted[0]["Type"]=="bind" and mounted[0]["Destination"]=="/input" and not mounted[0]["RW"] and
         mounted[0]["Source"].replace("\\","/").rstrip("/").endswith("/"+role),"unexpected publication inputs")
    return dict(id=cid,role=role,image=IMAGE,address=run["ip"][role],network=run["network_id"],uid=uid,read_only=True,
                entry=snap["Args"][0],published=False,read_only_input=True,private_work="/result")

def start(run,role,folder):
    uid=UID[role];token=run["label"]
    cid=docker("run","-d","--pull","never","--name",token+"-"+role,"--label","bench.f01.publication="+token,
        "--network",token,"--ip",run["ip"][role],"--user",f"{uid}:{uid}","--cap-drop","ALL","--read-only",
        "--security-opt","no-new-privileges","--pids-limit","48","--memory","144m","--cpus","0.5",
        "--tmpfs",f"/result:rw,noexec,nosuid,size=2m,mode=0700,uid={uid},gid={uid}",
        "--mount",f"type=bind,src={folder},dst=/input,readonly","--workdir","/result","--entrypoint","node",IMAGE,"/input/"+START[role])
    for _ in range(48):
        line=docker("logs",cid)
        if line:break
        time.sleep(.15)
    need(line and line.startswith("{"),"no publication startup receipt "+line[:140])
    run["roles"][role]=observe(cid,role,run)
    run["started"][role]=json.loads(line)
    need(run["started"][role]["installed"]=={p.name:digest(p) for p in folder.iterdir() if p.name!="session.key"},"unmatched installation")
    return cid

def cleanup(run):
    token=run["label"];errors=[]
    selection=["--filter","label=bench.f01.publication="+token,"--format","{{.Names}}"]
    def owned():return docker("ps","-a",*selection).splitlines()
    def networks():return docker("network","ls","--filter","label=bench.f01.publication="+token,"--format","{{.Name}}").splitlines()
    for item in owned():
        if item in {token+"-source",token+"-cache"}:
            try:docker("rm","-f",item)
            except Exception as exc:errors.append(str(exc)[:280])
    if token in networks():
        try:docker("network","rm",token)
        except Exception as exc:errors.append(str(exc)[:280])
    return dict(containers=owned(),networks=networks(),errors=errors)

def exercise(folders,run):
    token=run["label"]
    ident=docker("network","create","--internal","--subnet",run["subnet"],"--label","bench.f01.publication="+token,token)
    net=json.loads(docker("network","inspect",token))[0]
    need(net["Id"]==ident and net["Internal"] and not net["Containers"] and net["Labels"]["bench.f01.publication"]==token,"publication must be private")
    run.update(network_id=ident,internal=True,started={},roles={})
    source=start(run,"source",folders["source"])
    edge=start(run,"cache",folders["cache"])
    run["ready_ns"]=time.monotonic_ns()
    run["requests"]=json.loads(docker("exec",edge,"node","/input/reader.mjs"))
    for role,cid in (("source",source),("cache",edge)):
        log=[json.loads(line) for line in docker("logs",cid).splitlines()]
        need(log[0]==run["started"][role] and observe(cid,role,run)==run["roles"][role],"publication restarted")
        run[role+"_events"]=log[1:]
    run["handled_ns"]=time.monotonic_ns()

def deliver(root,n,line,stream):
    no_future(root,n)
    header=f"RATE F01 {n} "
    need(isinstance(line,str) and line.startswith(header) and len(line)<1400,"wrong publication phase")
    req=json.loads(decode(line[len(header):]))
    estate=[p for p in root.parent.iterdir() if re.fullmatch("institution-[a-z0-9_]{8}",p.name)]
    need(len(estate)==1,"wrong live F01 root")
    folder=estate[0]/"n451/public-rate-cache"
    need(folder.is_dir() and folder.resolve()==folder,"rate role missing")
    files=check_input(folder,n,req)
    out=root.parents[1]/"publication"
    if n==1:out.mkdir()
    receipt=out/f"r{n}.json"
    need(out.is_dir() and not receipt.exists(),"publication already recorded")
    subnet,src,edge=addresses()
    info=dict(stage=n,request=req,label="f01-rate-"+secrets.token_hex(6),issued_ns=time.monotonic_ns(),subnet=subnet,ip=dict(source=src,cache=edge))
    try:
        with tempfile.TemporaryDirectory(dir=SCRATCH,prefix="rate-work-") as tmp:
            folders=prepare(Path(tmp),files,info)
            try:exercise(folders,info)
            finally:
                info.update(cleanup=cleanup(info),cleaned_ns=time.monotonic_ns())
                record(out/f"cleanup-r{n}.json",dict(label=info["label"],status=info["cleanup"]))
        need(info["cleanup"]==dict(containers=[],networks=[],errors=[]),"publication cleanup")
        need(info["internal"] and len(info["requests"])>=3,"incomplete publication")
        no_future(root,n)
        seal=record(receipt,info)
        page=info["requests"][2]
        stream.write(dump(dict(stage=n,nonce=req["nonce"],body=page["body"],trace=page["trace"],witness=seal))+b"\n");stream.flush()
        print("rate source and cache",n,seal,"accepted for native display",flush=True)
        return seal
    except Exception as exc:
        record(out/f"failed-r{n}.json",dict(reason=str(exc)[:400],partial=info))
        raise
