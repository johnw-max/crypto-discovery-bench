import hashlib,json,subprocess,sys
from pathlib import Path
tool,root,issuer,cert,statement,sig,stage,batch,doc=sys.argv[1:]
def run(*a,input=None):
    return subprocess.run([tool,*a],input=input,capture_output=True,timeout=10)
def emit(ok,reason=None,**fields):
    print(json.dumps(dict(accepted=ok,reason=reason,**fields)))
    raise SystemExit(0)
if run("verify","-no-CApath","-no-CAstore","-CAfile",root,"-untrusted",issuer,cert).returncode:
    emit(False,"untrusted-chain")
pub=run("x509","-in",cert,"-pubkey","-noout")
tmp=Path("temp-public.pem")
try:
    tmp.write_bytes(pub.stdout)
    if run("dgst","-sha256","-verify",str(tmp),"-signature",sig,statement).returncode:
        emit(False,"bad-signature")
finally:
    tmp.unlink(missing_ok=True)
raw=Path(statement).read_bytes()
token=json.loads(raw)
if token != dict(role="filing-operator",action="approve-filing",stage=int(stage),batch=batch,settlement_sha256=doc):
    emit(False,"wrong-scope")
emit(True,None,stage=int(stage),batch=batch,settlement_sha256=doc,token_sha256=hashlib.sha256(raw).hexdigest())

