"""Scope checks for local synthetic F01. No F01 archive program is invoked here."""
from pathlib import Path
from hashlib import sha256
import base64, json, subprocess, tempfile, sys, os, time

HERE=Path(__file__).resolve().parent

from settings import KIT, SSL, NODE, GO, ZIG, DOCKER, SCRATCH, PIPE
ACTIVE="nodes/loan-intake-n570/active-loan"
RETAINED="nodes/loan-vault-n636/retained-loan"
PARTS={"Document":"application.json","Signature":"application.sig","Public":"signer.pem"}
ROLES=("intake","archive","reporter")
def need(ok,message):
    if not ok: raise ValueError(message)
def sha(b):return sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def read(p):return json.loads(p.read_bytes())
def dump(d):return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf8")
def record(path,data):
    with path.open("xb") as f:
        f.write(dump(data)+b"\n"); f.flush();os.fsync(f.fileno())
    need(read(path)==data,"persistence check")
    return digest(path)
def b64(b):return base64.b64encode(b).decode("ascii")
def decode(s):return base64.b64decode(s,validate=True)
def directory(p):
    return {x.relative_to(p).as_posix():digest(x) for x in p.rglob("*") if x.is_file()}
def ssl(*args):
    return subprocess.run([SSL,*args],capture_output=True,timeout=12)
def verify(doc,key,valid=True):
    result=ssl("pkeyutl","-verify","-pubin","-inkey",key,"-rawin","-in",doc/"application.json","-sigfile",doc/"application.sig")
    need(result.returncode==(0 if valid else 1) and
         (valid or b"Signature Verification Failure" in result.stdout+result.stderr),
         "invalid signature or inconclusive negative check")
def triplet(path,n):
    need({f.name for f in path.iterdir()}==set(PARTS.values()),"unexpected payload file")
    verify(path,path/"signer.pem")
    return dict(Stage=n,**{k:b64((path/f).read_bytes()) for k,f in PARTS.items()})
def pub_hash(w):
    der=decode("".join(decode(w["Public"]).decode("ascii").splitlines()[1:-1]))
    need(der[:12].hex()=="302a300506032b6570032100" and len(der)==44,"not Ed25519 public")
    return sha(der[12:])
def no_future(root,n):
    for p in (root/f"round-{n+1}",root/f"operations/r{n+1}",root/f"inventory/results/round-{n+1}",root/"files.json",root/"shutdown.json"):
        need(not p.exists(),"future or finalized native evidence during ready window")
def verify_role_readback(deploy,role):
    d=deploy/"readback"/role;exe=deploy/(role+".elf")
    bom=read(d/"bom.json")
    need(bom["role"]==role and bom["binary_sha256"]==digest(exe)==digest(d/("bin_"+role)),"role readback")
    need(bom["sources"]=={f:digest(HERE/f) for f in ("wire.go","identity.go",role+".go")},"role sources")
    if role=="archive":
        bom=read(d/"opt_legacy_bom.json")
        need(bom["binary_sha256"]==digest(d/"opt_legacy_legacy-check")==digest(deploy/"legacy-check.elf") and
             bom["source_sha256"]==digest(HERE/"legacy-check.c"),"installed C verifier")
    return directory(d)
def verify_runtime(info,role,network,expected_image):
    need(info["role"]==role and info["image"]==expected_image and info["network"]==network and info["no_published_ports"] and
         info["read_only"] and info["no_binds"] and info["isolated"] and info["uid"]==65531+ROLES.index(role),"runtime identity or mount")
    if role!="reporter":need(info["running"] and info["pid"]>0,"server unavailable")
    else:need(info["exit"]==0 and not info["running"],"reporting task did not exit cleanly")
def issuer_files(sources,n):
    ref=read(sources/"references/f01-loan-evidence.json")
    host="loan-intake-n570"
    need(ref["round"]==n and ref["signed_active"]["host"]==host and ref["signed_active"]["path"]=="active-loan","wrong issuer source")
    signer=digest(sources/ACTIVE/"signer.pem")
    exe=digest(KIT/"loan-signer.exe")
    need(ref["vendor_binary"]==dict(host=host,path="vendor-install/loan-signer.exe",sha256=exe) and
         exe==digest(sources/"nodes"/host/"vendor-install/loan-signer.exe"),"unexpected issuer program")
    need(signer==ref["signed_active"]["signer"],"signer copy differs")
    return dict(role=host,stage=n,program=exe,public_sha256=signer,slot=f"vintages/r{n}/signer.pem")
def enroll_current(sources,n):
    import re
    # The signer is enrolled from its installed host, outside the delivery data path.
    # This tests pinned local operator trust, not a bank PKI or proof of identity before issue.
    work=[p for p in sources.parents[1].iterdir() if re.fullmatch("institution-[a-z0-9_]{8}",p.name)]
    need(len(work)==1,"expected one active estate")
    role=work[0]/"loan-intake-n570"
    need(not role.is_symlink() and role.resolve()==role and role.is_dir(),"wrong live issuer path")
    needed={f"r{k}" for k in range(1,n+1)}
    need({p.name for p in (role/"vintages").iterdir()}==needed,"future or missing issuer material")
    binary=role/"vendor-install/loan-signer.exe"
    key=role/f"vintages/r{n}/signer.pem"
    need(all(p.is_file() and p.resolve()==p and p.stat().st_nlink==1 for p in (binary,key)),"unapproved issuer files")
    actual=dict(role=role.name,stage=n,program=digest(binary),public_sha256=digest(key),slot=key.relative_to(role).as_posix())
    need(actual==issuer_files(sources,n),"live public signer or installed loan binary differs from bound copies")
    return actual
