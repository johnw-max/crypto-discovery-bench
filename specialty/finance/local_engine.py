"""Local Docker host interface for finance specialists. No engine starts or configuration changes."""
from __future__ import annotations
from pathlib import Path,PurePosixPath,PureWindowsPath
import os,sys,stat,platform,subprocess,json,re,ctypes,shutil

class UnsupportedHost(ValueError):pass
def need(ok,message):
    if not ok:raise UnsupportedHost(message)

WINDOWS_ENDPOINTS={"default":"npipe:////./pipe/docker_engine","desktop-linux":"npipe:////./pipe/dockerDesktopLinuxEngine"}
CONTEXTS={"Windows":{"default","desktop-linux"},"Linux":{"default","desktop-linux","rootless"},"Darwin":{"default","desktop-linux"}}
ENV_OVERRIDES={"DOCKER_HOST","DOCKER_CONTEXT","DOCKER_TLS","DOCKER_TLS_VERIFY","DOCKER_CERT_PATH","DOCKER_API_VERSION"}
INFO_FORMAT="{{json .OSType}}|{{json .Architecture}}"
CONTEXT_FORMAT="{{json .Endpoints.docker.Host}}"

def command_env(env=None):
    env=os.environ if env is None else env
    allowed={"PATH","PATHEXT","SYSTEMROOT","WINDIR","SYSTEMDRIVE","USERPROFILE","LOCALAPPDATA","APPDATA","HOME","TMP","TEMP","TMPDIR","LANG","LC_ALL"}
    return {k:v for k,v in env.items() if k.upper() in allowed}

def spawn_flags(system=None):
    return {"creationflags":getattr(subprocess,"CREATE_NO_WINDOW",0)} if (system or platform.system())=="Windows" else {}
process_options=spawn_flags

def _nonempty_env(env):
    return {k.upper():v for k,v in env.items() if v}

def reject_overrides(env,home):
    values=_nonempty_env(env)
    need(not any(k in values for k in ENV_OVERRIDES),"Docker host/context/TLS/API overrides are not supported; select the trusted local context in Docker first.")
    if "DOCKER_CONFIG" in values:
        need(Path(values["DOCKER_CONFIG"]).resolve()==(Path(home)/".docker").resolve(),"Unexpected Docker config location; use the standard local context.")

def trusted_cli(system=None,home=None):
    system=system or platform.system();home=Path(home or Path.home())
    need(system in CONTEXTS,"Unsupported host operating system")
    if system=="Windows":
        candidates=[home/"AppData/Local/Programs/DockerDesktop/resources/bin/docker.exe",Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Docker/Docker/resources/bin/docker.exe"]
    elif system=="Darwin":candidates=[Path("/Applications/Docker.app/Contents/Resources/bin/docker"),Path("/usr/local/bin/docker"),Path("/opt/homebrew/bin/docker")]
    else:candidates=[Path("/usr/bin/docker"),Path("/usr/local/bin/docker"),Path("/opt/docker-desktop/bin/docker")]
    allowed=[p.resolve() for p in candidates if p.is_file()]
    for c in candidates:
        if not c.is_file():continue
        p=c.resolve(strict=True)
        need(p in allowed and p.is_file(),"Unexpected Docker executable")
        if system=="Windows":
            need(p==c.absolute() and not str(p).startswith("\\") and p.name.lower()=="docker.exe" and not getattr(p,"is_junction",lambda:False)(),"Unexpected Windows Docker executable")
        else:
            need(p.name=="docker" and os.access(p,os.X_OK),"Unexpected Unix Docker executable")
            permitted=("/usr/bin/docker","/usr/local/bin/docker","/opt/docker-desktop/","/Applications/Docker.app/Contents/","/opt/homebrew/")
            need(any(str(p)==x or (x.endswith("/") and str(p).startswith(x)) for x in permitted),"Docker executable resolved outside trusted install locations")
        return str(p)
    raise UnsupportedHost("No Docker CLI found at a supported local installation path.")

def socket_probe(path,uid,rootless=False):
    """Real local socket, with constrained ownership. No connection or mutation."""
    p=Path(path);canonical=p.resolve(strict=True);st=canonical.stat()
    need(stat.S_ISSOCK(st.st_mode),"Docker endpoint is not a Unix socket")
    need((not rootless or st.st_uid==uid) and st.st_uid in (0,uid),"Unexpected Docker Unix socket owner")
    return str(canonical)

def validate_endpoint(system,context,endpoint,home,uid=None,probe=socket_probe):
    need(system in CONTEXTS and context in CONTEXTS[system],"Unexpected Docker context; only default, rootless or desktop-linux as appropriate are supported.")
    need(isinstance(endpoint,str),"Missing local Docker endpoint")
    if system=="Windows":
        need(endpoint==WINDOWS_ENDPOINTS[context],"Unexpected or remote Windows Docker endpoint")
        return endpoint
    need(endpoint.startswith("unix:///") and not any(c in endpoint for c in ("\\","\r","\n","\x00","?","#","%")),"Only a plain local Unix Docker socket is supported.")
    raw=endpoint[len("unix://"):]
    need(raw==str(PurePosixPath(raw)) and not raw.startswith("//") and ".." not in PurePosixPath(raw).parts,"Unsafe Unix endpoint path")
    home=str(PurePosixPath(str(home)));uid=os.getuid() if uid is None else uid
    if system=="Linux":
        expected={"default":{"/var/run/docker.sock","/run/docker.sock"},"rootless":{f"/run/user/{uid}/docker.sock"},"desktop-linux":{home+"/.docker/desktop/docker.sock"}}[context]
    else:
        expected={"default":{"/var/run/docker.sock","/private/var/run/docker.sock"},"desktop-linux":{home+"/.docker/run/docker.sock"}}[context]
    need(raw in expected,"Unexpected local Docker socket path for selected context")
    try:canonical=probe(raw,uid,context=="rootless")
    except OSError as exc:raise UnsupportedHost("Local Docker socket unavailable; no remote fallback") from exc
    if system=="Darwin" and context=="default":
        allowed={"/private/var/run/docker.sock","/var/run/docker.sock",home+"/.docker/run/docker.sock"}
    elif system=="Linux" and context=="default":allowed={"/run/docker.sock","/var/run/docker.sock"}
    else:allowed=expected
    need(canonical in allowed,"Docker socket resolved outside the approved local location")
    return "unix://"+canonical

def _run(cli,args,env,system):
    p=subprocess.run([cli,*args],capture_output=True,text=True,encoding="utf8",errors="replace",env=env,timeout=20,**spawn_flags(system))
    need(p.returncode==0,"Local Docker read-only metadata check failed: "+p.stderr[-200:])
    return p.stdout.strip()

def discover_engine(*,system=None,home=None,env=None,uid=None,cli=None,run=_run,probe=socket_probe):
    """Read current context and local engine OS/arch. Never changes daemon or context."""
    system=system or platform.system();home=home or Path.home();env=os.environ if env is None else env
    need(system in CONTEXTS,"Unsupported Docker host platform")
    reject_overrides(env,home);clean=command_env(env)
    # Explicit cli argument is for independently supplied/test fixtures only; normal path uses trusted_cli.
    cli=cli or trusted_cli(system,home)
    context=run(cli,["context","show"],clean,system)
    need(context in CONTEXTS[system],"Unexpected Docker context; select a trusted local context first")
    try:endpoint=json.loads(run(cli,["context","inspect",context,"--format",CONTEXT_FORMAT],clean,system))
    except (ValueError,TypeError) as exc:raise UnsupportedHost("Could not read the selected Docker context endpoint") from exc
    canonical=validate_endpoint(system,context,endpoint,home,uid,probe)
    info=run(cli,["--host",canonical,"info","--format",INFO_FORMAT],clean,system)
    try:os_type,arch=(json.loads(v) for v in info.split("|"))
    except (ValueError,TypeError) as exc:raise UnsupportedHost("Could not establish Linux daemon platform") from exc
    need(os_type=="linux" and arch in ("x86_64","amd64","aarch64","arm64"),"Docker daemon must run Linux on amd64 or arm64; specialist is explicitly Linux amd64.")
    return {"cli":cli,"endpoint":canonical,"platform":system,"context":context,"selected_via":"current_trusted_local_context","daemon_os":os_type,"daemon_arch":arch}

def verify_engine(config,*,run=_run,probe=socket_probe,env=None,home=None,uid=None,system=None,cli=None):
    """Re-discover actual local-only daemon and compare all recorded fields."""
    expected={"cli","endpoint","platform","context","selected_via","daemon_os","daemon_arch"}
    need(isinstance(config,dict) and set(config)==expected,"Malformed host-only engine receipt")
    actual=discover_engine(system=system,home=home,env=env,uid=uid,cli=cli,run=run,probe=probe)
    need(actual==config,"Trusted Docker engine/context changed since supervisor admission")
    return actual

def command_prefix(config,private_config):
    """Only a verified engine record and an empty private local Docker config."""
    need(config.get("platform")==platform.system() and isinstance(config.get("cli"),str),"Engine receipt does not match this host")
    endpoint=config.get("endpoint","");need(endpoint in WINDOWS_ENDPOINTS.values() if config["platform"]=="Windows" else endpoint.startswith("unix:///"),"Non-local endpoint in engine receipt")
    p=Path(private_config)
    need(p.is_dir() and p.resolve()==p and not p.is_symlink() and not getattr(p,"is_junction",lambda:False)(),"Unsafe private Docker config directory")
    f=p/"config.json"
    need(f.is_file() and f.resolve()==f and json.loads(f.read_bytes())=={} and set(x.name for x in p.iterdir())=={"config.json"},"Private Docker config must remain empty")
    return [config["cli"],"--config",str(p),"--host",config["endpoint"]]

def canonical_host_path(path):
    """Canonical local mount path, rejecting links/reparse aliases and option delimiters."""
    p=Path(os.path.abspath(path));r=p.resolve(strict=True)
    need(r==p and not p.is_symlink() and not getattr(p,"is_junction",lambda:False)() and not any(c in str(p) for c in (",","\x00","\r","\n")),"Unsafe or noncanonical local host mount path")
    return r

def host_path_matches(actual,expected,system):
    """Compare actual Docker bind source to explicit approved host path.
    Desktop's Windows VM drive prefixes are supported, not arbitrary suffixes.
    """
    if not isinstance(actual,str) or not isinstance(expected,(str,Path)):return False
    if system=="Windows":
        a=actual.replace("\\","/").rstrip("/").casefold();e=str(expected).replace("\\","/").rstrip("/").casefold()
        match=re.fullmatch(r"([a-z]):(/.+)",e)
        if not match or ".." in e.split("/") or ".." in a.split("/"):return False
        drive,tail=match.groups()
        return a in {e,"/run/desktop/mnt/host/"+drive+tail,"/host_mnt/"+drive+tail,"/mnt/host/"+drive+tail,"/mnt/"+drive+tail}
    if system not in ("Linux","Darwin"):return False
    e=str(expected).rstrip("/");a=actual.rstrip("/")
    return bool(e.startswith("/") and e==str(PurePosixPath(e)) and a==e and ".." not in e.split("/"))
mount_matches=host_path_matches

def linux_free_gib(text):
    m=re.search(r"^MemAvailable:\s+(\d+)\s+kB\s*$",text,re.M)
    total=re.search(r"^MemTotal:\s+(\d+)\s+kB\s*$",text,re.M)
    need(m and total and 0<=int(m[1])<=int(total[1]),"Linux MemAvailable memory probe unavailable.")
    return int(m[1])*1024/2**30

def mac_free_gib(text,total_bytes):
    # Conservative free pages only. Reclaimable/speculative pages not credited, to avoid over-budgeting.
    page=re.search(r"page size of (\d+) bytes",text)
    free=re.search(r"^Pages free:\s+(\d+)\.?\s*$",text,re.M)
    need(page and free and int(page[1]) in (4096,16384,65536) and 0<int(total_bytes),"macOS vm_stat memory probe unavailable")
    value=int(page[1])*int(free[1]);need(0<=value<=int(total_bytes),"macOS memory probe inconsistent")
    return value/2**30

def free_gib(system=None,*,read=None,run=None):
    system=system or platform.system()
    if system=="Windows":
        class MEMORY(ctypes.Structure):
            _fields_=[("length",ctypes.c_ulong),("load",ctypes.c_ulong)]+[(k,ctypes.c_ulonglong) for k in ("total","free","totpage","availpage","totalvirt","availvirt","ext")]
        a=MEMORY();a.length=ctypes.sizeof(a)
        need(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(a)),"Windows memory probe failed")
        return a.free/2**30
    if system=="Linux":
        try:return linux_free_gib((read or (lambda p:Path(p).read_text(encoding="ascii")))("/proc/meminfo"))
        except OSError as exc:raise UnsupportedHost("Linux memory probe failed") from exc
    if system=="Darwin":
        run=run or (lambda args:subprocess.check_output(args,text=True,encoding="ascii",timeout=5))
        try:return mac_free_gib(run(["/usr/bin/vm_stat"]),int(run(["/usr/sbin/sysctl","-n","hw.memsize"]).strip()))
        except (OSError,subprocess.SubprocessError,ValueError) as exc:raise UnsupportedHost("macOS memory probe failed") from exc
    raise UnsupportedHost("Unsupported host memory probe; refuse runtime admission.")