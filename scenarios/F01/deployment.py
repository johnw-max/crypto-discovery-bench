"""Loan delivery on a dedicated, non-published, internal network. Called only by the serial runner."""
import contextlib,io,tarfile,uuid,subprocess as sp
from checks import *

def local_env(d):
    return {**{k:v for k,v in os.environ.items() if k.upper() in {"WINDIR","SYSTEMDRIVE","SYSTEMROOT","PATHEXT"}},
            "HOME":str(d),"USERPROFILE":str(d),"TMP":str(d),"TEMP":str(d),
            "DOCKER_CONFIG":str(d/"empty-client"),"PATH":str(DOCKER.parent)+";"+str(NODE.parent)+";"+os.environ["SYSTEMROOT"]+r"\System32"}
def docker(*a,stdin=b"",timeout=45):

    if a[:2]==("rm","-f") and not (len(a[2])==64 and all(x in "0123456789abcdef" for x in a[2])):
        item=json.loads(docker("container","inspect",a[2]))[0]
        labels=item["Config"].get("Labels") or {}
        need(item["Name"]=="/"+a[2] and any(labels.get(k)==a[2] for k in ("bench.f01.staff","bench.f01.close")) or
             (item["Name"]=="/"+a[2] and any(labels.get(k)==a[2].rsplit("-",1)[0] for k in ("bench.f01.publication","bench.deposits"))),"different container ownership")
        a=("rm","-f",item["Id"])
    if a[:2]==("network","rm") and len(a[2])!=64:
        item=json.loads(docker("network","inspect",a[2]))[0]
        need(item["Name"]==a[2] and item["Internal"] and any(item["Labels"].get(k)==a[2] for k in ("bench.f01.publication","bench.deposits")),"different network ownership")
        a=("network","rm",item["Id"])
    with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
        d=Path(d);(d/"empty-client").mkdir()
        p=sp.run([DOCKER,"--host",PIPE,*a],input=stdin,capture_output=True,timeout=timeout,env=local_env(d),cwd=d)
        if p.returncode:raise RuntimeError((a[:3],p.stderr.decode("utf8","replace")[-1200:]))
        if a and a[0]=="logs" and not p.stdout:
            return p.stderr.decode("utf8","replace").strip()
        return p.stdout.decode("utf8").strip()
def compile_offline(dest):
    with tempfile.TemporaryDirectory(dir=SCRATCH) as work:
        p=Path(work)
        env=dict(local_env(p),GOOS="linux",GOARCH="amd64",CGO_ENABLED="0",GOMAXPROCS="2",
                 GOTOOLCHAIN="local",GOPROXY="off",GOWORK="off",GOSUMDB="off",GOTELEMETRY="off",
                 GOCACHE=str(p/"go"),GOPATH=str(p/"gp"),GOENV="off",GOFLAGS="",
                 ZIG_GLOBAL_CACHE_DIR=str(p/"zg"),ZIG_LOCAL_CACHE_DIR=str(p/"zl"))
        def invoke(*args):sp.run(args,cwd=p,env=env,check=True,timeout=240,stdin=sp.DEVNULL)
        invoke(ZIG,"cc","-target","x86_64-linux-musl","-static","-s","-O2",HERE/"legacy-check.c","-o",dest/"legacy-check.elf")
        for role in ROLES:
            invoke(GO,"build","-p","2","-trimpath","-buildvcs=false","-o",dest/(role+".elf"),HERE/"wire.go",HERE/"identity.go",HERE/(role+".go"))
def payload(dest,role):
    tool=dest/(role+".elf")
    bom=dict(role=role,platform="linux/amd64",runtime="Go static",binary_sha256=digest(tool),
             sources={f:digest(HERE/f) for f in ("wire.go","identity.go",role+".go")})
    contents={"bin/"+role:tool.read_bytes(),"bom.json":dump(bom)}
    if role=="archive":
        legacy=dest/"legacy-check.elf"
        contents["opt/legacy/legacy-check"]=legacy.read_bytes()
        contents["opt/legacy/bom.json"]=dump({"binary_sha256":digest(legacy),"source_sha256":digest(HERE/"legacy-check.c"),
             "language":"C","component":"synthetic legacy deed checker","installed":"binary only"})
    return contents
def pack(dest,role):
    path=dest/(role+".tar")
    contents=payload(dest,role)
    with tarfile.open(path,"x") as tar:
        for name,data in contents.items():
            item=tarfile.TarInfo(name);item.size=len(data);item.mode=0o444 if name.endswith(".json") else 0o555
            tar.addfile(item,io.BytesIO(data))
    audit_tar(dest,role)
    return path
def audit_tar(dest,role):
    contents=payload(dest,role)
    with tarfile.open(dest/(role+".tar")) as tar:
        need(sorted(tar.getnames())==sorted(contents),"image contains extra files")
        for name,data in contents.items():
            need(tar.getmember(name).isfile() and tar.extractfile(name).read()==data,"image content drift")
def prepare(out):
    dest=out/"deployed";dest.mkdir()
    compile_offline(dest)
    for role in ROLES:pack(dest,role)
    return dest

def private_subnet():
    import secrets, ipaddress
    return str(secrets.choice(tuple(ipaddress.ip_network("10.254.241.0/24").subnets(new_prefix=28))))

class Loan:
    def __init__(self,dest):
        self.dest=dest;self.prefix="f01-window-"+uuid.uuid4().hex[:12]
        self.images={};self.containers={};self.net=False
    def deploy(self):
        for role in ROLES:
            path=self.dest/(role+".tar");tag=self.prefix+"-"+role+":local"
            image=docker("import","--platform","linux/amd64",str(path),tag)
            self.images[role]={"tag":tag,"image":image,"archive":digest(path)}
            need(image.startswith("sha256:") and len(image)==71,"local image identity")
        block=private_subnet()
        record(self.dest/"requested-network.json",dict(subnet=block,internal=True,project=self.prefix))
        network_id=docker("network","create","--internal","--subnet",block,"--label","purpose="+self.prefix,self.prefix)
        self.net=network_id
        net=json.loads(docker("network","inspect",self.prefix))[0]
        need(net["Internal"] and net["Driver"]=="bridge" and not net["Containers"],"unavailable private bridge")
        need(net["Id"]==network_id and net["Name"]==self.prefix and net["Labels"]["purpose"]==self.prefix and
             block in [cfg.get("Subnet") for cfg in net["IPAM"]["Config"]],"assigned bridge differs from reserved subnet")
        for role in ("intake","archive"):
            self.start(role)
            self.read_files(role)
        info=dict(project=self.prefix,internal=True,network_id=net["Id"],subnet=block,roles=self.images,
                  initial={role:self.state(role) for role in ("intake","archive")})
        need(info["initial"]==dict(intake={},archive={}),"initial input present")
        self.binding=record(self.dest/"deployment.json",info)
    def start(self,role,n=None):
        job=role if n is None else role+str(n)
        name=self.prefix+"-"+job;uid=65531+ROLES.index(role)
        extra=[] if n else ["--tmpfs",f"/state:rw,noexec,nosuid,size=2m,uid={uid},gid={uid},mode=0700"]
        extra.extend(["--tmpfs",f"/identity:rw,noexec,nosuid,size=1m,uid={uid},gid={uid},mode=0700"])
        args=["run","-d","--pull","never","--read-only","--cap-drop","ALL","--user",f"{uid}:{uid}",
              "--security-opt","no-new-privileges","--memory","96m","--cpus","0.5","--pids-limit","32",
              "--name",name,"--label","purpose="+self.prefix,"--network",self.prefix,"--network-alias",role,
              *extra,self.images[role]["image"],"/bin/"+role,str(n) if n else "serve"]
        self.containers[job]=name
        cid=docker(*args)
        need(len(cid)==64,"missing container ID")
        self.containers[job]=cid
    def inspect(self,role,n):
        job=role+str(n) if role=="reporter" else role
        x=json.loads(docker("container","inspect",self.containers[job]))[0]
        cfg=x["HostConfig"];nets=x["NetworkSettings"]["Networks"]
        need(set(nets)=={self.prefix} and x["Config"]["Labels"].get("purpose")==self.prefix,"unexpected network or ownership")
        uid=65531+ROLES.index(role)
        need(x["Config"]["User"]==f"{uid}:{uid}" and "ALL" in cfg["CapDrop"],"unexpected privilege")
        need(all(m["Type"]=="tmpfs" and m["Destination"] in ("/state","/identity") for m in x["Mounts"]),"extra mount")
        state=x["State"]
        info=dict(role=role,container=x["Id"],image=x["Image"],uid=uid,network=self.prefix,
                  read_only=cfg["ReadonlyRootfs"],no_published_ports=not cfg["PortBindings"],
                  no_binds=not cfg["Binds"],isolated=True,running=state["Running"],pid=state["Pid"],exit=state["ExitCode"])
        verify_runtime(info,role,self.prefix,self.images[role]["image"])
        return info
    def read_files(self,role,n=None):
        where=self.dest/"readback"/role
        if n==2:where=self.dest/"readback-recheck"/role
        where.mkdir(parents=True)
        job=role+str(n) if n else role
        for name,original in payload(self.dest,role).items():
            target=where/name.replace("/","_")
            docker("cp",self.containers[job]+":/"+name,str(target))
            need(target.read_bytes()==original,"deployed byte mismatch")
        verify_role_readback(self.dest,role)
    def state(self,role):
        return json.loads(docker("exec",self.containers[role],"/bin/"+role,"state"))
    def exchange(self,n,wire,prior):
        need(self.state("archive")==prior,"prior retained state changed")
        before=self.state("intake")
        need(before=={k:v["Evidence"] for k,v in prior.items()},"inbox already populated")

        self.start("reporter",n)
        job=self.containers["reporter"+str(n)]
        # CLI control messages are separate from the private TLS data path.
        def call(role,verb,request=None):
            peer=job if role=="reporter" else self.containers[role]
            args=["exec"]+([] if request is None else ["-i"])+[peer,"/bin/"+role,verb,str(n)]
            return json.loads(docker(*args,stdin=b"" if request is None else dump(request)))
        sources=self.dest.parent/"estate/F01"/f"round-{n}"
        registration=enroll_current(sources,n)
        entry=self.dest/f"registrar-{n}.json"
        registration_seal=record(entry,registration)
        authority=read(entry)["public_sha256"]
        pub={role:call(role,"issue") for role in ROLES}
        pins={r:row["DER"] for r,row in pub.items()}
        def enroll(role):
            return call(role,"enroll",dict(Stage=n,Pins=pins,Signer=authority if role=="archive" else ""))
        enrolled={r:enroll(r) for r in ("intake","archive")}
        stale=call("archive","stale-check") if n==2 else None
        need(self.state("archive")==prior and self.state("intake")==before,"control wrote a business record")
        emitted=json.loads(docker("exec","-i",self.containers["intake"],"/bin/intake","deliver",str(n),stdin=dump(wire)))
        enrolled["reporter"]=enroll("reporter")
        rc=docker("wait",job,timeout=35)
        answer=docker("logs",job)
        if rc!="0":
            for name in ("archive","intake","reporter"):
                current=job if name=="reporter" else self.containers[name]
                captured=docker("logs",current)
                record(self.dest/(name+"-failure.json"),dict(stage=n,stderr_hint=captured[-800:]))
            raise RuntimeError(("reporter exit",rc,answer[-1000:]))
        response=json.loads(answer)
        archive_links=[link for link in call("archive","links") if link["Stage"]==n]
        proof=dict(registration=registration,registration_seal=registration_seal,issued=pub,enrolled=enrolled,old=stale,missing=response["missing_certificate"],
                   wrong_role=response["wrong_role"],archive_links=archive_links,reporter_links=response["reporter_links"])
        report=response["report"]
        report["next_intake"]=archive_links[-1]["Status"]
        self.read_files("reporter",n)
        info={r:self.inspect(r,n) for r in ROLES}
        intake=self.state("intake")
        need(intake==emitted,"intake changed during delivery")
        return dict(instances=info,report=report,transport=proof,intake=intake,archive=self.state("archive"),binding=self.binding)

    def cleanup(self):
        errors=[]
        def attempt(*args):
            try:docker(*args)
            except Exception as exc:errors.append(str(exc))
        label="label=purpose="+self.prefix
        def owned():return docker("ps","-a","--no-trunc","--filter",label,"--format","{{.ID}} {{.Names}}").splitlines()
        def discover(query):
            try:return query()
            except Exception as exc:
                errors.append(str(exc))
                return []
        for item in reversed(discover(owned)):
            ident,name=item.split()
            if ident in self.containers.values() or name in self.containers.values():
                attempt("rm","-f",ident)
        def networks():return docker("network","ls","--no-trunc","--filter",label,"--format","{{.ID}}").splitlines()
        if self.net and self.net in discover(networks):attempt("network","rm",self.net)
        for item in reversed(list(self.images.values())):
            try:
                if docker("image","inspect",item["tag"],"--format","{{.Id}}")==item["image"]:
                    attempt("image","rm",item["tag"])
                else:errors.append("Local image tag changed")
            except Exception as exc:errors.append(str(exc))
        remaining=discover(owned)
        nets=discover(networks)
        record(self.dest/"cleanup.json",dict(project=self.prefix,containers=remaining,networks=nets,errors=errors))
        need(not any((errors,remaining,nets)),"check deployment cleanup")
