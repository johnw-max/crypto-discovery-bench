import ledger_witness as policy
import hashlib, ipaddress, json, os, secrets, ssl, subprocess, sys, tempfile, time
from pathlib import Path
PY=["python","-I","-B"]

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def canon(d): return json.dumps(d,separators=(",",":")).encode()
def docker(*args):
    from deployment import docker as local_only
    return local_only(*map(str,args))
def require(condition):
    if not condition: raise ValueError("archive or deployment boundary mismatch")
def stage(r,rnd,src,dst,ip1,ip2):
    a=r/"n657/deposit-workflow/deposits.sqlite"
    b=r/"n287/deposit-reconciliation"/f"r{rnd}"
    c=json.loads((b/"audit-peer.json").read_bytes())
    require(sha(a)==sha(b/"received.sqlite"))
    require(c["stage"]==rnd and sha(b/"audit.py")==sha(policy.KIT/"f01_ledger_audit_worker.py"))
    posted=policy.read(a.parent/"posting-receipt.json")
    host=(policy.HERE/"ledger_server.py").read_text(encoding="utf8")
    (src/"server.py").write_text(host,encoding="utf-8")
    (src/"origin.sqlite").write_bytes(a.read_bytes())
    (src/"origin.json").write_bytes(canon(dict(stage=rnd,batch=c["batch"],bind=ip1,event=posted["event"])))
    guard='assert ipaddress.ip_address(peer["ip"]).is_loopback and ipaddress.ip_address(cfg["receiver_ip"]).is_loopback'
    worker=(policy.KIT/"f01_ledger_audit_worker.py").read_text(encoding="utf-8")
    require(worker.count(guard)==1)
    guard2=guard.replace(guard,f"assert peer['ip']=={ip1!r} and cfg['receiver_ip']=={ip2!r} and peer['port']==9443")
    (dst/"audit.py").write_text(worker.replace(guard,guard2),encoding="utf-8")
    (dst/"received.sqlite").write_bytes((b/"received.sqlite").read_bytes())
    return c,b
def tempfile_tls(src,dst):
    openssl=policy.SSL
    subprocess.run([openssl,"req","-new","-x509","-days","1","-nodes","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-subj","/CN=ledger-attestation.test","-addext","subjectAltName=DNS:ledger-attestation.test","-keyout","ephemeral.key","-out","leaf.crt"],cwd=src,capture_output=True,check=True)
    (dst/"ledger-peer-root.crt").write_bytes((src/"leaf.crt").read_bytes())
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((src/"leaf.crt").read_text())).hexdigest()

def addresses():
    block=secrets.choice(tuple(ipaddress.ip_network("10.247.94.0/24").subnets(new_prefix=29)))
    return str(block),str(block[2]),str(block[3])

def isolate(token,nonce,role,ip,uid,image):
    o=json.loads(docker("container","inspect",nonce))[0]
    cfg=o["HostConfig"]; nets=o["NetworkSettings"]["Networks"]
    require(o["Id"]==nonce and o["Image"]==image and o["State"]["Running"] and o["Config"]["Labels"].get("bench.deposits")==token)
    require(o["Config"]["User"]==f"{uid}:{uid}" and "ALL" in cfg["CapDrop"] and not cfg["Privileged"])
    require(cfg["ReadonlyRootfs"] and not cfg["PortBindings"] and list(nets)==[token] and nets[token]["IPAddress"]==ip)
    inputs=[a for a in o["Mounts"] if a["Type"]=="bind"]
    require(len(inputs)==1 and inputs[0]["Destination"]=="/input" and not inputs[0]["RW"])
    require(all(m["Destination"] in ("/input","/result") for m in o["Mounts"]))
    return dict(role=role,id=nonce,uid=uid,address=ip,isolated=True,read_only=True,published=False,input_read_only=True,image=image)

def readback(cid,files,base="/input"):
    cmd="import hashlib,json,pathlib,sys; print(json.dumps({p:hashlib.sha256(pathlib.Path(sys.argv[1],p).read_bytes()).hexdigest() for p in sys.argv[2:]}))"
    actual=json.loads(docker("exec",cid,*PY,"-c",cmd,base,*files))
    require(actual==files)
    return actual

def work_session(info,rnd,token,image,src,dst,ip1,ip2,cert):
    disk={p.name:sha(p) for p in src.iterdir() if p.suffix!=".key"}
    adisk={p.name:sha(p) for p in dst.iterdir()}
    require(set(disk)=={"origin.json","origin.sqlite","server.py","leaf.crt"} and set(adisk)=={"audit.py","received.sqlite","ledger-peer-root.crt","audit-peer.json"})
    def start(role,ip,uid,root,*cmd):
        return docker("run","-d","--pull","never","--name",f"{token}-{role}","--label",f"bench.deposits={token}",
                      "--network",token,"--ip",ip,"--read-only","--user",f"{uid}:{uid}",
                      "--tmpfs",f"/result:rw,noexec,nosuid,size=2m,mode=0700,uid={uid},gid={uid}",
                      "--cap-drop","ALL","--memory","96m","--cpus","0.5","--pids-limit","32",
                      "--security-opt","no-new-privileges","--mount",f"type=bind,src={root},dst=/input,readonly",
                      "--workdir","/result",image,*PY,*cmd)
    ni=start("source",ip1,65521,src,"/input/server.py","--serve","/input")
    ai=start("audit",ip2,65522,dst,"-c","import time; time.sleep(100)")
    for _ in range(20):
        text=docker("logs",ni)
        if text:break
        time.sleep(.25)
    wire=json.loads(text)
    require(wire["port"]==9443)
    # Only the audit role copies its read-only package to its own memory workspace.
    bridge="from shutil import copyfile; " + "; ".join(f"copyfile('/input/{f}','{f}')" for f in adisk)
    docker("exec",ai,*PY,"-c",bridge)
    info.update(origin=ni,auditor=ai,installed_origin=disk,installed_audit=adisk,
                origin_readback=readback(ni,disk),auditor_readback=readback(ai,adisk))
    info["working_copy_audit_sha256"]=readback(ai,adisk,"/result")["audit.py"]
    good=json.loads(docker("exec",ai,*PY,"audit.py"))
    bad=json.loads(docker("exec",ai,*PY,"audit.py","--check-control"))
    require(good["verified"] and good["response_sha256"]==wire["sha"] and good["ledger_sha256"]==disk["origin.sqlite"] and good["source_cert_sha256"]==cert)
    require(bad==policy.FAILURE)
    info["calls"]=[json.loads(x) for x in docker("logs",ni).splitlines()[1:]]
    info["isolation"]=dict(source=isolate(token,ni,"source",ip1,65521,image),audit=isolate(token,ai,"audit",ip2,65522,image))
    require(readback(ai,adisk,"/result")==adisk)
    info.update(actual=good,control=bad,verified_ns=time.monotonic_ns())

def clean(token):
    args=["--filter",f"label=bench.deposits={token}","--format","{{.Names}}"]
    def occupants():return docker("ps","-a",*args).splitlines()
    def networks():return docker("network","ls","--filter",f"label=bench.deposits={token}","--format","{{.Name}}").splitlines()
    errors=[]
    for name in occupants():
        if name in (token+"-audit",token+"-source"):
            try:docker("rm","-f",name)
            except Exception as e:errors.append(str(e)[-640:])
    if token in networks():
        try:docker("network","rm",token)
        except Exception as e:errors.append(str(e)[-640:])
    return dict(containers=occupants(),network=networks(),errors=errors)

def witness(case,rnd,expected_image):
    policy.no_future(case,rnd)
    out=case.parents[1]/"deposits-isolation"
    if rnd==1:out.mkdir()
    require(out.is_dir() and not (out/f"r{rnd}.json").exists())
    previous=None
    if rnd==2:
        previous=sha(out/"r1.json")
        require(policy.read(case.parents[1]/"deployed/window-1.json")["ledger"]==previous)
    observed_ns=time.monotonic_ns()
    binding=policy.linked(case,rnd)
    working,measured=policy.observe_work(case,rnd,binding)
    token="f01-ledger-"+secrets.token_hex(6)
    subnet,ip1,ip2=addresses()
    image=docker("image","inspect",expected_image,"--format","{{.Id}}")
    require(image==expected_image and image.startswith("sha256:"))
    info=dict(round=rnd,source="estate/F01",binding=binding,observed_ns=observed_ns,original_audit_source=sha(working/policy.AUDIT/f"r{rnd}/audit.py"),
              prior_receipt=previous,work_before=measured,network=subnet,image=image,mode="internal-container",label=token)
    try:
        with tempfile.TemporaryDirectory(prefix="deposit-",dir=out) as work:
            src=Path(work)/"origin";dst=Path(work)/"audit";src.mkdir();dst.mkdir()
            cfg,b=stage(working,rnd,src,dst,ip1,ip2)
            cert=tempfile_tls(src,dst)
            (dst/"audit-peer.json").write_bytes(canon(dict(stage=rnd,batch=cfg["batch"],receiver_ip=ip2,peer=dict(ip=ip1,port=9443,dns="ledger-attestation.test",der=cert))))
            try:
                ident=docker("network","create","--internal","--subnet",subnet,"--label",f"bench.deposits={token}",token)
                net=json.loads(docker("network","inspect",token))[0]
                require(net["Internal"] and net["Id"]==ident and net["Labels"]["bench.deposits"]==token and not net["Containers"])
                info.update(internal=True,network_id=ident)
                work_session(info,rnd,token,image,src,dst,ip1,ip2,cert)
            finally:
                info.update(clean=clean(token),cleaned_ns=time.monotonic_ns())
                policy.record(out/f"cleanup-r{rnd}.json",dict(label=token,status=info["clean"]))
        require(binding==policy.linked(case,rnd))
        same,info["work_after"]=policy.observe_work(case,rnd,binding)
        require(same==working)
        policy.verify_phase(info,binding,rnd)
        target=out/f"r{rnd}.json"
        pin=policy.record(target,info)
        policy.verify_phase(policy.read(target),binding,rnd)
        policy.no_future(case,rnd)
        print("ledger witness",rnd,pin,flush=True)
        return pin
    except Exception as exc:
        policy.record(out/f"failed-r{rnd}.json",dict(error=str(exc)[-1300:],partial=info))
        raise
