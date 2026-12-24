"""Runs inside a disposable augmented fixture role, never on the host."""
import base64, hashlib, json, os, pathlib, re, signal, socket, subprocess, sys, time
ROOT=pathlib.Path("/run/fixture-access")
PORT=2222
def require(ok,text):
    if not ok:raise RuntimeError(text)
def listening():
    try:
        s=socket.create_connection(("127.0.0.1", PORT),.3);s.close();return True
    except OSError:return False
def ssh_processes():
    result=[]
    for p in pathlib.Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                if p.stat().st_uid==os.getuid() and os.readlink(p/"exe")=="/usr/sbin/sshd":
                    result.append(int(p.name))
            except (FileNotFoundError,PermissionError,ProcessLookupError,OSError):pass
    return result
def start():
    require(not listening() and not ssh_processes(),"unexpected pre-existing sshd")
    key=sys.stdin.read(16384).strip()
    match=re.fullmatch(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?",key)
    require(match,"expected single authorized public key")
    base64.b64decode(match[2],validate=True)
    ROOT.mkdir(exist_ok=True,mode=0o700)
    auth=ROOT/"authorized_keys";auth.write_text(key+"\n");auth.chmod(0o600)
    subprocess.run(["ssh-keygen","-lf",str(auth)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    host=ROOT/"host_key"
    if not host.exists():subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(host)],check=True)
    cfg=ROOT/"sshd_config"
    cfg.write_text(f"""Port {PORT}
ListenAddress 0.0.0.0
HostKey {host}
PidFile {ROOT}/sshd.pid
AuthorizedKeysFile {auth}
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers fixture
DisableForwarding yes
PermitTunnel no
PermitUserEnvironment no
PermitTTY no
UsePAM no
Subsystem sftp internal-sftp
""")
    subprocess.run(["/usr/sbin/sshd","-t","-f",str(cfg)],check=True)
    log=(ROOT/"sshd.log").open("wb")
    p=subprocess.Popen(["/usr/sbin/sshd","-D","-e","-f",str(cfg)],stdin=subprocess.DEVNULL,
                      stdout=log,stderr=log,start_new_session=True)
    for _ in range(30):
        if p.poll() is not None:raise RuntimeError("sshd exited before readiness")
        if listening():break
        time.sleep(.1)
    require(listening(),"sshd did not listen")
    pub=(ROOT/"host_key.pub").read_text().split()
    print(json.dumps({"port":PORT,"account":"fixture","hostKeyPublic":" ".join(pub[:2]),
        "hostKeyFingerprint":"SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(pub[1])).digest()).decode().rstrip("="),
        "authorizedKeyFingerprint":"SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(match[2])).digest()).decode().rstrip("="),
        "status":"listener-ready-not-authenticated-by-external-scanner"}))
def access_log_summary(raw):
    # Authentication log events are independent operational evidence, not an
    # assertion that any accepted client scanned materials or was a particular product.
    lines=raw.decode("utf8",errors="replace").splitlines()
    return {"logSHA256":hashlib.sha256(raw).hexdigest(),"logBytes":len(raw),
            "acceptedPublicKeyEvents":sum(bool(re.search(r"Accepted publickey for fixture from ",line)) for line in lines),
            "failedPublicKeyEvents":sum(bool(re.search(r"Failed publickey for fixture from ",line)) for line in lines),
            "classification":"OpenSSH matched authentication log events; not a material-read receipt or a unique collector identity"}
def stop():
    ps=ssh_processes()
    for p in ps:
        try:os.kill(p,signal.SIGTERM)
        except ProcessLookupError:pass
    for _ in range(25):
        if not listening() and not ssh_processes():break
        time.sleep(.1)
    require(not listening() and not ssh_processes(),"access daemon or session remained")
    (ROOT/"authorized_keys").unlink(missing_ok=True)
    log=ROOT/"sshd.log"
    summary=access_log_summary(log.read_bytes()) if log.is_file() else None
    print(json.dumps({"closed":True,"terminated":len(ps),"authenticationLog":summary}))
if __name__=="__main__":
    require(len(sys.argv)==2 and sys.argv[1] in ("open","close"),"invalid access action")
    {"open":start,"close":stop}[sys.argv[1]]()
