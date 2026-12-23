"""Launch only the F04 underwriting role in an owned disconnected container."""
import json
import os
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import uuid

CLI=Path(os.environ["BENCH_DOCKER"])
ENDPOINT=os.environ["BENCH_PIPE"]
IMAGE=os.environ["BENCH_IMAGE"]
if not CLI.is_absolute() or ENDPOINT not in ("npipe:////./pipe/dockerDesktopLinuxEngine","npipe:////./pipe/docker_engine","f04-host-rpc") or not re.fullmatch(r"sha256:[0-9a-f]{64}",IMAGE):
    raise ValueError("local CLI, local engine and full image ID required")
UID=23281
LABEL="org.f04.underwriting-isolation"
INSTALL="/opt/f04/underwriting-app"
SCRATCH="/work"
FILES={"underwriting-authority.mjs","authority-policy.json","signing-feed.pem","broker-public.pem"}


@dataclass(frozen=True)
class RoleProfile:
    role: str
    uid: int
    mount: str
    program: str


UNDERWRITER=RoleProfile("underwriting-decision",UID,INSTALL,"underwriting-authority.mjs")
POLICY=RoleProfile("policy-register",23282,"/opt/f04/policy-app","policy-worker.mjs")
BROKER=RoleProfile("broker-origin",23283,"/opt/f04/broker-app","broker-worker.mjs")
FILES_BY_ROLE={
    BROKER.role:{"broker-intake.mjs","broker-worker.mjs"},
    UNDERWRITER.role:FILES,
    POLICY.role:{"policy-worker.mjs","policy-issue.mjs","signing-feed.pem","broker-public.pem","underwriting-public.pem"},
}
CID=re.compile(r"[a-f0-9]{64}\Z")


def require(ok,why):
    if not ok:raise RuntimeError(why)


def client_env():
    return {k:v for k,v in os.environ.items() if k.upper() in ("SYSTEMROOT","WINDIR","SYSTEMDRIVE","TEMP","TMP")}


def host_source_matches(actual,expected,host_platform):
    if host_platform == "win32":
        return actual.replace(chr(92),"/").casefold()==expected.replace(chr(92),"/").casefold()
    if host_platform in ("linux","darwin"):
        return actual==expected
    raise ValueError("unsupported host platform receipt")


def canonical(path):
    st=path.lstat()
    return path.resolve(strict=True)==path and not path.is_symlink() and not path.is_junction() and not (
        getattr(st,"st_file_attributes",0)&0x400)


def create_args(app,name,profile=UNDERWRITER,mailbox=None):
    require(profile in (UNDERWRITER,POLICY,BROKER),'unapproved role profile')
    require("," not in str(app) and '"' not in str(app),"invalid underwriting mount path")
    options=["container","create","--name",name,"--label",LABEL+"="+name,"--interactive",
            "--pull=never","--network=none","--ipc=none","--read-only","--user",f"{profile.uid}:{profile.uid}",
            "--cap-drop=ALL","--security-opt=no-new-privileges=true","--no-healthcheck",
            "--pids-limit=48","--memory=192m","--cpus=0.5","--workdir",SCRATCH,"--tmpfs",
            f"{SCRATCH}:rw,noexec,nosuid,nodev,uid={profile.uid},gid={profile.uid},mode=0700,size=8388608",
            "--mount",f"type=bind,src={app},dst={profile.mount},readonly",
            ]
    require(bool(mailbox)==(profile in (BROKER,POLICY)),"mailbox required only on the broker/policy roles")
    if mailbox:
        require(re.fullmatch(r"f04-broker-mail-[0-9a-f]{32}",mailbox),"invalid mailbox identity")
        read_only="" if profile==BROKER else ",readonly"
        options.extend(["--mount",f"type=volume,src={mailbox},dst=/mail,volume-nocopy{read_only}"])
    return options+["--entrypoint","/usr/local/bin/node",IMAGE,profile.mount+"/"+profile.program]


class NoNetworkRoleCarrier:
    def __init__(self,app,work,profile,mailbox=None):
        require(profile in (UNDERWRITER,POLICY,BROKER),"unapproved role profile")
        self.mailbox=mailbox
        self.profile=profile
        self.app=Path(app)
        self.work=Path(work)
        require(self.app.parent==self.work.parent and canonical(self.app) and canonical(self.work),
                "disconnected underwriting package roots")
        require({p.name for p in self.app.iterdir()}==FILES_BY_ROLE[profile.role] and
                all(p.is_file() and canonical(p) for p in self.app.iterdir()),"unexpected role install files")
        self.name="f04-"+profile.role+"-"+uuid.uuid4().hex
        self.cid=None
        self.attempted=False
        self.config=self.work.parent/"docker-config"
        self.config.mkdir()
        with (self.config/"config.json").open("x",encoding="utf-8") as f:f.write("{}\n")
        self.prefix=[str(CLI),"--config",str(self.config),"--host",ENDPOINT]
        self.env=client_env()

    def docker(self,*args,allow_absent=False):
        result=subprocess.run([*self.prefix,*args],cwd=self.work,env=self.env,encoding="utf-8",
            capture_output=True,timeout=20,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        if result.returncode!=0:
            if allow_absent and re.search(r"no such (?:container|object)",result.stderr,re.I):return None
            raise RuntimeError("Docker "+" ".join(args[:2])+f" exited {result.returncode}: "+result.stderr.strip()[-1200:])
        return result.stdout

    def info(self,target,allow_absent=False):
        text=self.docker("container","inspect",target,allow_absent=allow_absent)
        if text is None:return None
        records=json.loads(text)
        require(len(records)==1,"unexpected underwriting container inspection")
        return records[0]

    def identity(self,row):
        require(row["Config"]["Labels"][LABEL]==self.name and row["Name"]=="/"+self.name and
                CID.fullmatch(row["Id"]),"underwriting role ownership")
        if self.cid is not None:require(row["Id"]==self.cid,"underwriting container changed")

    def expected_host_source(self):
        if ENDPOINT != "f04-host-rpc": return str(self.app)
        platform=os.environ["BENCH_HOST_PLATFORM"]
        sep=chr(92) if platform=="win32" else "/"
        return os.environ["BENCH_HOST_ROOT"].rstrip("/"+chr(92))+sep+"sealed"+sep+self.name

    def boundary(self,running):
        row=self.info(self.cid)
        self.identity(row)
        config,host=row["Config"],row["HostConfig"]
        require(row["Image"]==IMAGE and config["User"]==f"{self.profile.uid}:{self.profile.uid}" and
                config["Entrypoint"]==["/usr/local/bin/node"] and
                config["Cmd"]==[self.profile.mount+"/"+self.profile.program],"unexpected underwriting image or entry")
        require(host["NetworkMode"]=="none" and host["IpcMode"]=="none" and host["ReadonlyRootfs"] and
                not host["Privileged"] and host.get("PidMode")!="host" and not host.get("PortBindings") and
                not host.get("PublishAllPorts"),"underwriting network or root boundary")
        require("ALL" in host["CapDrop"] and not host.get("CapAdd") and
                any(value.startswith("no-new-privileges") for value in host["SecurityOpt"]),
                "underwriting process privileges")
        require(set(host["Tmpfs"])=={SCRATCH} and {"noexec","nodev","nosuid","rw",f"uid={self.profile.uid}",f"gid={self.profile.uid}","mode=0700"}
                <=set(host["Tmpfs"][SCRATCH].split(",")),"underwriting private tmpfs")
        binds=[m for m in row["Mounts"] if m["Type"]=="bind"]
        requested=[item for item in host["Mounts"] if item["Type"]=="bind"]
        shared=[item for item in row["Mounts"] if item["Type"]=="volume"]
        declared=[item for item in host["Mounts"] if item["Type"]=="volume"]
        require(len(shared)==len(declared)==bool(self.mailbox),"unexpected role mailbox count")
        if self.mailbox:
            require(shared[0]["Name"]==declared[0]["Source"]==self.mailbox and
                    shared[0]["Destination"]==declared[0]["Target"]=="/mail" and
                    shared[0]["RW"]==(self.profile==BROKER) and declared[0].get("ReadOnly",False) is (self.profile==POLICY) and
                    declared[0]["VolumeOptions"]["NoCopy"],"unexpected role mailbox authorization")
        require(len(binds)==len(requested)==1 and binds[0]["Destination"]==self.profile.mount and not binds[0]["RW"] and
                requested[0]["Type"]=="bind" and requested[0]["ReadOnly"] and requested[0]["Target"]==self.profile.mount and
                host_source_matches(requested[0]["Source"],self.expected_host_source(),os.environ.get("BENCH_HOST_PLATFORM","win32")),
                "underwriting host mount scope")
        require(all(item["Type"] in ("bind","volume") or item["Type"]=="tmpfs" and item["Destination"]==SCRATCH
                    for item in row["Mounts"]),"unexpected underwriting mount")
        require(bool(row["State"]["Running"])==running,"underwriting running state")
        networks=row["NetworkSettings"].get("Networks") or {}
        require(set(networks)<={"none"} and not any((row["NetworkSettings"].get("Ports") or {}).values()),
                "unexpected underwriting network attachment")
        return {"containerId":self.cid,"image":IMAGE,"uid":self.profile.uid,"network":"none","portsPublished":False,
                "readOnlyRoot":True,"readOnlyInstall":self.profile.mount,"privateScratch":SCRATCH,"mountedAppCount":1,
                **({"mailbox":self.mailbox,"mailboxReadOnly":self.profile==POLICY} if self.mailbox else {})}

    def start(self):
        require((os.name=="nt" or ENDPOINT=="f04-host-rpc") and CLI.is_file(),"local Docker CLI required")
        available=json.loads(self.docker("image","inspect",IMAGE))
        require(len(available)==1 and available[0]["Id"]==IMAGE and available[0]["Os"]=="linux" and
                not available[0]["Config"].get("Volumes"),"pre-existing Node image differs")
        self.attempted=True
        received=self.docker(*create_args(self.app,self.name,self.profile,self.mailbox)).strip()
        require(CID.fullmatch(received),"Docker did not return an underwriting container ID")
        self.cid=received
        self.boundary(False)
        return subprocess.Popen([*self.prefix,"container","start","--attach","--interactive",self.cid],
            cwd=self.work,env=self.env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=None,encoding="utf-8",creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))

    def cleanup(self):
        if not self.attempted:return None
        row=self.info(self.name,allow_absent=True)
        if row is not None:
            self.identity(row)
            self.docker("container","rm","--force",row["Id"])
        require(self.info(self.name,allow_absent=True) is None and
                (self.cid is None or self.info(self.cid,allow_absent=True) is None),
                "underwriting container absence unverified")
        return {"containerId":self.cid,"confirmedAbsent":True}


class UnderwritingCarrier(NoNetworkRoleCarrier):
    def __init__(self,app,work):
        super().__init__(app,work,UNDERWRITER)
