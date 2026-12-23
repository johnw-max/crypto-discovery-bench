"""Optional product-neutral standard SSH access layer for the existing container runner."""
import io, ipaddress, json, re, shutil, tarfile, tempfile
from pathlib import Path
import lab, lifecycle

TOOLS=Path(__file__).resolve().parent
BUILDER="""ARG BASE
FROM ${BASE}
USER root
RUN test -x /usr/sbin/sshd && command -v python3 && command -v ssh-keygen && command -v uname && command -v mktemp && command -v cat && command -v chmod && command -v rm && ! getent passwd 65532 && useradd --uid 65532 --create-home --shell /bin/sh fixture && usermod -p '*NP*' fixture && mkdir -p /work /run/sshd
COPY payload/ /
COPY remote_access_node.py remote_tls_node.py /opt/fixture-access/
RUN chmod 0555 /lab /estate && for f in /index /site /graph; do if [ -f "$f" ]; then chmod 0555 "$f"; fi; done
USER 65532:65532
"""
class ScopedEngine(lifecycle.FixedEngine):
    def __init__(self,cli,context,subnet=None):
        super().__init__(cli,context)
        self.subnet=str(ipaddress.ip_network(subnet,strict=True)) if subnet else None
        if self.subnet:
            n=ipaddress.ip_network(self.subnet)
            lab.require(n.version==4 and n.is_private and 24<=n.prefixlen<=26,"choose a dedicated private /24 to /26 for institution roles")
    def call(self,*args,**opts):
        if args[:2]==("network","create") and self.subnet:
            args=(*args[:-1],"--subnet",self.subnet,args[-1])
        return super().call(*args,**opts)

class AccessEngine(ScopedEngine):
    def __init__(self,cli,context,base,base_id,public_key,subnet=None,roles=None):
        super().__init__(cli,context,subnet)
        lab.require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,200}",base),"invalid local image reference")
        lab.require(lifecycle.IMAGE_ID.fullmatch(base_id),"expected base image ID sha256:...")
        trusted=self.info("image",base)
        lab.require(trusted["Id"]==base_id,"trusted local image ID differs")
        arch=json.loads(self.call("info","--format","{{json .Architecture}}"))
        platform={"x86_64":"amd64","amd64":"amd64","aarch64":"arm64","arm64":"arm64"}.get(arch)
        lab.require(trusted.get("Os")=="linux" and trusted.get("Architecture")==platform,"trusted access layer architecture differs from local engine")
        self.base,self.base_id=base,base_id
        self.roles=frozenset(roles or ())
        lab.require(all(re.fullmatch(r"(?:publisher|receiver|relay|edge|origin-[12]|node-[0-9]{2}|service-[0-9]{2})", x) for x in self.roles),"invalid selected access role")
        self.key=public_key.read_bytes()
        lab.require(len(self.key)<16384 and re.fullmatch(rb"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\r?\n?",self.key),"expected single SSH public key file")
    def call(self,*args,**opts):
        if args[:2]==("image","import"):
            archive=Path(args[-1]); role=archive.stem
            lab.require(role in lifecycle.IMAGE_ROLES,"unexpected access archive")
            entry=self.state["images"][role];tag=entry["tag"]
            lab.require(self.info("image",tag,optional=True) is None,"exclusive access image tag already exists")
            lab.require(self.info("image",self.base)["Id"]==self.base_id,"trusted base changed")
            binding=archive.parent/"bindings.json"
            lab.require(lab.sha(binding.read_bytes())==self.state["preparedBindingsSHA256"],"prepared binding changed before derivative build")
            plan_path=archive.parent/"plan.json";pins=lab.read_json(binding)
            lab.require(lab.sha(plan_path.read_bytes())==pins["plan.json"],"prepared plan changed before derivative build")
            p=lab.read_json(plan_path)
            bound=p["runtimeTarSHA256"] if role=="role" else p["receiverTarSHA256"]
            raw=archive.read_bytes()
            lab.require(lab.sha(raw)==bound,"prepared image archive changed before derivative build")
            with tempfile.TemporaryDirectory(prefix=".fixture-access-build-",dir=self.state_file.parent) as d:
                build=Path(d);payload=build/"payload";payload.mkdir()
                with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tar:
                    for m in tar.getmembers():
                        if m.name in {"lab","estate","index","site","graph"}:
                            lab.require(m.isfile(), "unexpected fixture executable type")
                            (payload/m.name).write_bytes(tar.extractfile(m).read())
                lab.require((payload/"lab").is_file() and (payload/"estate").is_file(),"fixture binaries missing")
                (build/"Dockerfile").write_text(BUILDER,encoding="utf8")
                for f in ("remote_access_node.py","remote_tls_node.py"):
                    shutil.copyfile(TOOLS/f,build/f)
                lab.Engine.call(self,"build","--network","none","--pull=false","--build-arg",f"BASE={self.base}",
                    "--label",f"{lab.LABEL}={self.state['prefix']}","--tag",tag,build)
            image=self.info("image",tag);image_id=image["Id"]
            lab.require(lifecycle.IMAGE_ID.fullmatch(image_id),"unexpected derived image ID")
            entry["id"]=image_id;entry["preparedTarSHA256"]=bound;entry["trustedBaseImageID"]=self.base_id
            lab.record(self.state_file,self.state)
            lifecycle.verify_owned_image(self.state,image,image_id,tag)
            return (image_id+"\n").encode()
        if args and args[0]=="run" and "--network" in args and args[args.index("--network")+1]==self.state["prefix"]:
            role=args[args.index("--name")+1].removeprefix(self.state["prefix"]+"-")
            if not self.selected(role): return super().call(*args,**opts)
            a=list(args); n=a.index("--entrypoint")
            a[n:n]=["--tmpfs","/tmp:rw,exec,nosuid,nodev,size=48m,mode=0700,uid=65532,gid=65532",
                    "--tmpfs","/run/fixture-access:rw,noexec,nosuid,nodev,size=2m,mode=0700,uid=65532,gid=65532"]
            for flag in ("--memory","--memory-swap"):a[a.index(flag)+1]="128m"
            args=tuple(a)
        return super().call(*args,**opts)
    def selected(self,role):
        return not self.roles or role in self.roles
    def access(self,role,action):
        lab.require(self.selected(role),"role excluded from authorized host profile")
        name=lab.resource(self.state,role)
        info=self.info("container",name)
        lab.require(info["Config"]["Labels"].get(lab.LABEL)==self.state["prefix"] and info["Config"]["User"]=="65532:65532" and
                    info["HostConfig"]["ReadonlyRootfs"],"access target is not owned disposable role")
        return json.loads(self.call("exec","-i",name,"python3","/opt/fixture-access/remote_access_node.py",action,
                         raw=self.key if action=="open" else None))
    def tls(self,targets):
        return json.loads(self.call("exec","-i",lab.resource(self.state,"publisher"),"python3",
                          "/opt/fixture-access/remote_tls_node.py",raw=lab.dump(targets)))
