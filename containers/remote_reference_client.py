"""Product-neutral reference scanner container entry; does not run a discovery product."""
from __future__ import annotations
import argparse,hashlib,json,os,pathlib,re,sys,tempfile
import remote_verify
def require(ok,msg):
    if not ok:raise ValueError(msg)
def actual_identity():
    import pwd,grp
    require(os.getuid()==65532 and os.getgid()==65532,"reference scanner must remain non-root UID/GID 65532")
    try: account=pwd.getpwuid(65532); group=grp.getgrgid(65532)
    except KeyError:raise ValueError("reference scanner named local account is missing") from None
    require(account.pw_name=="fixture-scanner" and account.pw_gid==65532 and group.gr_name=="fixture-scanner","reference scanner named identity differs")
def reference(scope_path,scope_sha,network,key_stream=None):
    actual_identity()
    raw=scope_path.read_bytes()
    require(re.fullmatch(r"[0-9a-f]{64}",scope_sha) and hashlib.sha256(raw).hexdigest()==scope_sha,"ready scope pin differs")
    scope=json.loads(raw)
    require(scope["schema"]==1 and scope["status"]=="ready-local-checkpoint" and scope["networkName"]==network and re.fullmatch(r"fixture-[0-9a-f]{16}",network),"wrong ready scope/dedicated network")
    if key_stream is None:result=remote_verify.live(scope)
    else:
        # The operator key stays exclusively inside this isolated client and its tmpfs.
        # No argv/env/file bind containing key bytes, and no credential logging.
        with tempfile.TemporaryDirectory(prefix="reference-") as tmp:
            p=pathlib.Path(tmp)/"operator-key"
            raw_key=key_stream.read()
            require(raw_key.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----") and raw_key.strip().endswith(b"-----END OPENSSH PRIVATE KEY-----"),"expected the operator OpenSSH private key through stdin")
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f:f.write(raw_key)
            del raw_key
            result=remote_verify.live(scope,p)
    result.update(schema=1,case=scope["case"],scopeSHA256=scope_sha,network=network,limitation="Independent reference observation, not a discovery product score or complete institution certification.")
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scope",required=True,type=pathlib.Path);p.add_argument("--scope-sha",required=True);p.add_argument("--network-name",required=True);p.add_argument("--ssh-key-stdin",action="store_true")
    a=p.parse_args()
    result=reference(a.scope,a.scope_sha,a.network_name,sys.stdin.buffer if a.ssh_key_stdin else None)
    print(json.dumps(result,indent=2,ensure_ascii=False));return 0 if result["pass"] else 1
if __name__=="__main__":raise SystemExit(main())
