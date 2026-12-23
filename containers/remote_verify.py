"""Independent static and live observations of a declared synthetic fixture scope.
This CLI is deliberately independent of any discovery product. The operator
must have permission to read the prepared data and access the exact private
runtime targets; it never enumerates a network or changes fixture content.
"""
from __future__ import annotations
import argparse, base64, hashlib, ipaddress, json, pathlib, re, shlex, shutil, socket, ssl, subprocess, tempfile

DIGEST=re.compile(r"[0-9a-f]{64}")
ROLE=re.compile(r"(?:publisher|receiver|relay|edge|origin-[12]|node-[0-9]{2}|service-[0-9]{2})")
SNI=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}")
def require(ok,message):
    if not ok:raise ValueError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):return json.loads(p.read_bytes())
def file_path(value,stage):
    prefix=f"/work/estate/{stage}/files/"
    require(value.startswith(prefix) and all(re.fullmatch(r"[A-Za-z0-9_.-]+", x) and x not in (".","..")
            for x in value[len(prefix):].split("/")),"non-scoped file path")
    return value

def static(scope,prepared):
    require(scope["status"]=="planned-not-observed","static requires planned manifest")
    prepared=prepared.resolve(strict=True)
    require(all((prepared/f).is_file() and not (prepared/f).is_symlink() for f in ("bindings.json","estate.json")),"prepared inputs must be regular files")
    require(sha((prepared/"bindings.json").read_bytes())==scope["preparedBindingsSHA256"],"wrong prepared binding")
    bindings=load(prepared/"bindings.json")
    raw=(prepared/"estate.json").read_bytes()
    require(sha(raw)==bindings["estate.json"],"estate bytes no longer bound")
    estate=json.loads(raw);require(estate["case"]==scope["case"],"wrong institution")
    observations=[]
    require([x["stage"] for x in scope["rounds"]]==[1,2],"incomplete or duplicate rounds")
    for stage in scope["rounds"]:
        n=stage["stage"]
        roles=[x["role"] for x in stage["nodes"]]
        current={k for k,v in estate["nodes"].items() if v["rounds"][n-1] is not None}
        require(len(roles)==len(set(roles)) and set(roles)==current,"missing or duplicate materialized role")
        for node in stage["nodes"]:
            role=node["role"];require(ROLE.fullmatch(role),"bad role")
            actual=estate["nodes"][role]["rounds"][n-1]["files"]
            matched=[]
            for f in node["files"]:
                require(DIGEST.fullmatch(f["sha256"]),"bad expected digest")
                p=file_path(f["path"],n)
                index=f["artifactRef"].rsplit("/",1)[-1]
                require(re.fullmatch(r"[0-9]+",index) and f["artifactRef"]==f"estate.json#/nodes/{role}/rounds/{n-1}/files/{index}","bad artifact reference")
                row=actual[int(index)]
                digest=sha(base64.b64decode(row["data"],validate=True))
                matched.append({"path":p,"sha256":digest,"matches":p==f"/work/estate/{n}/files/{row['path']}" and digest==f["sha256"]==row["sha256"]})
            require(len(matched)==len(actual) and len({f["path"] for f in matched})==len(actual),"static coverage mismatch")
            observations.append({"stage":n,"role":role,"files":matched})
    return {"profile":"static-artifacts","observations":observations,
            "pass":all(f["matches"] for n in observations for f in n["files"])}

def live(scope,key=None,ssh_cli="ssh"):
    require(scope["status"]=="ready-local-checkpoint","live verification requires the active ready checkpoint")
    stage=scope["stage"];require(stage in (1,2),"bad stage")
    results={"profile":"network-observation","tls":[],"hosts":[],"pass":True}
    for t in scope["network"]:
        ip=ipaddress.ip_address(t["address"]);port=int(t["port"]);sni=t["sni"]
        require(ip.version==4 and ip.is_private and not ip.is_loopback and 1<=port<=65535 and port!=2222 and SNI.fullmatch(sni),"invalid declared fixture target")
        item={"role":t["role"],"address":str(ip),"port":port,"sni":sni}
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
        try:
            with socket.create_connection((str(ip),port),4) as sock:
                with ctx.wrap_socket(sock,server_hostname=sni) as tls:
                    leaf=sha(tls.getpeercert(binary_form=True)); expected=t.get("runtimeLeafSHA256")
                    item.update({"leafSHA256":leaf,"version":tls.version(),"cipher":tls.cipher()[0],
                                 "expectedLeafSHA256":expected,"matches":leaf==expected if expected else None,
                                 "note":"fingerprint observation, not independent trust-store validation"})
        except (OSError,ssl.SSLError) as e:item.update({"error":str(e)[:180],"matches":False})
        results["pass"] &= item.get("matches") is True
        results["tls"].append(item)
    if key:
        cli=shutil.which(ssh_cli);require(cli,"OpenSSH client not found")
        key=key.resolve(strict=True);require(key.is_file(),"operator private key path missing")
        with tempfile.TemporaryDirectory() as folder:
            known=pathlib.Path(folder)/"known_hosts"
            for node in scope["nodes"]:
                a=node.get("ssh")
                if not a:continue
                ip=ipaddress.ip_address(node["address"]);role=node["role"]
                require(ip.version==4 and ip.is_private and ROLE.fullmatch(role) and a["account"]=="fixture" and a["port"]==2222,"wrong authorized host")
                pin=a["hostKeyPublic"]
                require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}",pin),"bad SSH host key pin")
                known.write_text(f"[{ip}]:2222 {pin}\n",encoding="ascii")
                files={file_path(f["path"],stage):f["sha256"] for f in node["files"]}
                require(files and all(DIGEST.fullmatch(d) for d in files.values()),"bad authorized file manifest")
                cmd="uname -sm; id -u; sha256sum -- "+" ".join(shlex.quote(p) for p in files)
                result={"role":role,"address":str(ip),"port":2222,"files":[]}
                try:
                    r=subprocess.run([cli,"-F","/dev/null","-i",str(key),"-p","2222","-T","-o","BatchMode=yes",
                        "-o","IdentitiesOnly=yes","-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(known),
                        "-o","ForwardAgent=no","-o","ClearAllForwardings=yes","fixture@"+str(ip),cmd],
                        capture_output=True,text=True,timeout=45)
                    require(r.returncode==0,"authorized SSH command failed")
                    lines=r.stdout.strip().splitlines()
                    require(len(lines)>=2 and lines[0].startswith("Linux ") and lines[1]=="65532","unexpected login identity")
                    read={}
                    for line in lines[2:]:
                        digest,p=line.split("  ",1)
                        require(p in files and p not in read and DIGEST.fullmatch(digest),"unexpected remote file receipt")
                        read[p]=digest
                    result.update({"os":lines[0],"uid":65532,"hostKeyFingerprint":a["hostKeyFingerprint"],
                                   "files":[{"path":p,"sha256":read.get(p),"expectedSHA256":h,"matches":read.get(p)==h} for p,h in files.items()],
                                   "matches":read==files})
                except (ValueError,OSError,subprocess.TimeoutExpired) as e:
                    result.update({"matches":False,"error":str(e)[:180]})
                results["pass"] &= result["matches"]
                results["hosts"].append(result)
        if not results["hosts"]:
            results["authorizedHostCollection"]="no-authorized-roles";results["pass"]=False
    else:
        results["authorizedHostCollection"]="not-requested"
    if not results["tls"] and not results["hosts"]:
        results["status"]="no-observations"
        results["pass"]=False
    return results

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("profile",choices=("static","live"))
    p.add_argument("--scope",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    p.add_argument("--prepared",type=pathlib.Path);p.add_argument("--ssh-key",type=pathlib.Path);p.add_argument("--ssh",default="ssh")
    a=p.parse_args();require(not a.out.exists(),"output must be new")
    scope=load(a.scope);require(scope["schema"]==1,"unsupported scope")
    if a.profile=="static":
        require(a.prepared and not a.ssh_key,"static needs prepared bundle only");result=static(scope,a.prepared)
    else:
        require(not a.prepared,"live uses current scope, not static prepared data");result=live(scope,a.ssh_key,a.ssh)
    result.update({"schema":1,"case":scope["case"],"scopeSHA256":sha(a.scope.read_bytes()),
                   "limitation":"Independent reference observation, not a discovery product score or complete institution certification."})
    with a.out.open("x",encoding="utf8") as f:json.dump(result,f,indent=2,ensure_ascii=False);f.write("\n")
    print("PASS" if result["pass"] else "INCOMPLETE",scope["case"],result["scopeSHA256"])
    return 0 if result["pass"] else 1
if __name__=="__main__":raise SystemExit(main())
