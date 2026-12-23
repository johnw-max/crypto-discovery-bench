"""Run local, read-only Linux roles with explicit images and no published ports."""
from pathlib import Path
import json
import os
import queue
import re
import subprocess
import tempfile
import threading
import uuid

ROLES = {"n772": (23772, "exchange.py"), "n365": (23365, "reconcile.mjs"), "n304": (23304, "restore.py")}
CLI = Path(os.environ["F03_DOCKER"])
PIPE = os.environ["F03_PIPE"]
LOCAL_IMAGES = {kind:os.environ["F03_"+kind.upper()+"_IMAGE"] for kind in ("node","python")}
CLIENT = Path(os.environ["F03_CLIENT_DIR"])
DOCKER = [str(CLI),"--config",str(CLIENT),"--host",PIPE]


def check(ok, text):
    if not ok:
        raise RuntimeError(text)


def docker(*args):
    return subprocess.run([*DOCKER,*args],capture_output=True,timeout=20,check=True,text=True,
                          env=client_env(),creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0)).stdout.strip()


def client_env():
    return {k:v for k,v in os.environ.items() if k.upper() in ("SYSTEMROOT","WINDIR","TEMP","TMP","SYSTEMDRIVE","PATHEXT")}


def resolve_images(args):
    check(args.isolated and os.name=="posix" and CLI.is_absolute() and CLI.is_file() and
          PIPE=="f03-host-rpc","local bounded transport required")
    check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}",PIPE) and ".." not in PIPE,"local pipe name")
    check(CLIENT.is_absolute() and CLIENT.is_dir() and CLIENT.resolve()==CLIENT and not (CLIENT/"config.json").exists(),
          "dedicated empty client profile required")
    check(len(set(LOCAL_IMAGES.values()))==2,"use separate images")
    versions = {"python":args.python_image, "node":args.node_image}
    check(versions==LOCAL_IMAGES,"unexpected local image versions")
    for kind, image in versions.items():
        check(image and re.fullmatch("sha256:[a-f0-9]{64}", image), "use a preverified local image ID")
        desc = json.loads(docker("image","inspect",image))[0]
        check(desc["Id"] == image and desc["Os"] == "linux" and desc["Architecture"] == "amd64" and
              not desc["Config"].get("Volumes"), kind+" local image mismatch")
    return versions


def receive(process, messages):
    try:
        for line in process.stdout:
            messages.put(json.loads(line))
    finally:
        messages.put(None)


class Role:
    def __init__(self, group, root, name, opts, images, inventory, *, node_spec=None):
        uid, program = node_spec or ROLES[name]
        self.name = name
        self.uid = uid
        local = root/name
        node = node_spec is not None or name == "n365"
        self.container = None
        work = Path(group.enter_context(tempfile.TemporaryDirectory(prefix="private-"+name+"-")))
        check(images==LOCAL_IMAGES,"missing role images")
        check(local.is_dir() and not local.is_symlink() and not local.is_junction() and local.resolve()==local and
              not any(c in str(local) for c in (",",'"',"\n","\r")),"invalid mount path")
        check(all(f.is_file() and not f.is_symlink() for f in local.iterdir()) and
              {f.name for f in local.iterdir()}==set(inventory),"role files")
        self.idfile = work/"cid"
        net=opts.network if name in ('n772','n365') else 'none'
        check(net=='none' or re.fullmatch(r"[0-9a-f]{64}",net),"network ID")
        if images:
            image = images["node" if node else "python"]
            self.container = "f03-proof-"+name+"-"+uuid.uuid4().hex
            self.image=image
            cmd = ["container","create","--name",self.container,"--label","bench.f03="+self.container,
                   "--rm","-i","--pull=never","--no-healthcheck",
                   "--user",f"{uid}:{uid}","--network="+net,"--read-only","--cap-drop=ALL",
                   "--security-opt=no-new-privileges","--pids-limit=48","--memory=192m","--cpus=0.5",
                   "--workdir=/tmp","--tmpfs",f"/tmp:rw,nosuid,nodev,noexec,uid={uid},gid={uid},mode=700,size=24m",
                   "--mount",f"type=bind,source={local},target=/app,readonly",
                   "--entrypoint", "node" if node else "python",image]
            cmd += ["/app/"+program] if node else ["-I","-B","-X","utf8","/app/"+program,"openssl"]
            cid=docker(*cmd)
            check(re.fullmatch(r"[0-9a-f]{64}",cid),"created container ID")
            self.idfile.write_text(cid,encoding="ascii")
            cmd=[*DOCKER,"container","start","--attach","--interactive",cid]
            env = client_env()
        self.replies = queue.Queue()
        self.process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),
                                        stderr=subprocess.PIPE, cwd=work, env=env)
        group.callback(self.close)
        self.thread = threading.Thread(target=receive, args=(self.process,self.replies), daemon=True)
        self.thread.start()
        info = self.read()
        check(info["role"] == name and info["installed"] == inventory, name+" installed-file mismatch")
        if images:
            details = self.owned()
            self.cid = details["Id"]
            host = details["HostConfig"]
            mounts = [m for m in details["Mounts"] if m["Type"] != "tmpfs"]
            check(details["State"]["Running"] and info["uid"] == uid and details["Image"] == image and
                  details["Config"]["Labels"]["bench.f03"] == self.container and
                  details["Config"]["User"]==f"{uid}:{uid}", "runtime identity")
            modes={net} if net=='none' else {net,opts.network_name}
            check(host["NetworkMode"] in modes and not host["PortBindings"] and host["ReadonlyRootfs"], "network/rootfs")
            if net!='none':
                attached=details["NetworkSettings"]["Networks"]
                check(len(attached)==1 and next(iter(attached.values()))["NetworkID"]==net,"bridge ID")
            check(len(mounts)==1 and not mounts[0]["RW"] and mounts[0]["Destination"]=="/app"
                  and mounts[0]["Source"].replace("\\","/").rstrip("/").split("/")[-1] == name
                  and set(host["Tmpfs"])=={"/tmp"} and not host["Privileged"], "mount scope")
            info["runtime"] = {"cid":self.cid, "image":image,"network":net,"ports":[],
                               "readonly":True,"mount":name,"tmpfs":host["Tmpfs"],"uid":uid}
        self.info = info

    def owned(self):
        check(self.idfile.is_file() and not self.idfile.is_symlink(),"missing container ID")
        cid=self.idfile.read_text(encoding="ascii").strip()
        check(re.fullmatch("[0-9a-f]{64}",cid) and cid==getattr(self,"cid",cid),"container ID")
        info=json.loads(docker("container","inspect",cid))[0]
        check(info["Id"]==cid and info["Name"]=="/"+self.container and info["Image"]==self.image
              and info["Config"]["Labels"].get("bench.f03")==self.container,"unowned container")
        return info
    def read(self):
        result = self.replies.get(timeout=35)
        if result is None:
            status = self.process.wait(timeout=10)
            # Error text is never stored in the evidence package.
            error = self.process.stderr.read().decode(errors="replace")[-600:]
            raise RuntimeError(f"{self.name} closed prematurely {status}: "+error)
        return result

    def call(self, obj):
        self.process.stdin.write(json.dumps(obj).encode()+b"\n")
        self.process.stdin.flush()
        return self.read()

    def close(self):
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            code=self.process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            try:
                if self.idfile.exists():
                    owned=self.owned()
                    if owned["State"]["Running"]:
                        docker("stop","--time","2",owned["Id"])
            finally:
                self.process.kill()
                self.process.wait(timeout=5)
            raise
        self.process.stdout.close()
        self.process.stderr.close()
        if self.container:
            remaining=docker("ps","--all","--no-trunc","--filter","label=bench.f03="+self.container,"--format","{{.ID}}")
            check(not remaining,"owned container cleanup not verified")
            if hasattr(self,"info"):
                self.info["runtime"]["exit_code"]=code
                self.info["runtime"]["absent_after_exit"]=True
        check(code==0, self.name+" worker failed on exit")


def witness_isolation(roles):
    ids = [actor.owned()["Id"] for actor in roles.values()]
    check(len(set(ids))==len(ids), "one container per station")
