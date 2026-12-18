"""Live independent settlement branch. Only role files are mounted, never the coordinator."""
import base64, json, sqlite3, subprocess
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from f03_roles.carrier import ROLES, Role, check, resolve_images, witness_isolation, LOCAL_IMAGES
from f03_roles.exercise import exercise

H=Path(__file__).resolve().parent
ENV=H.parent
digest=lambda b:sha256(b).hexdigest()
sha=lambda p:digest(p.read_bytes())
enc=lambda b:base64.b64encode(b).decode()
dec=lambda s:base64.b64decode(s,validate=True)
read=lambda p:json.loads(p.read_bytes())
def store(p,obj):
    with p.open("x",encoding="utf8") as f:json.dump(obj,f,indent=2,sort_keys=True)
def table(p,q,objects=False):
    db=sqlite3.connect(p.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)
    try:
        db.row_factory=sqlite3.Row
        return [(dict(r) if objects else list(r)) for r in db.execute(q)]
    finally:db.close()

def validate_operation(t,op,sig,ssl,stage,scope):
    obj=json.loads(op)
    check(obj["stage"]==stage and obj["office"]=="n772","scope sequence")
    parts={p.name:sha(p) for p in t.iterdir() if p.name not in ("operation.json","operation.sig")}
    check(obj["parts"]==parts,"technical closure")
    proof=read(t/"f03-separate-release.json")
    check(proof["scope"]==sha(scope) and proof["stage"]==stage,"scope closure")
    check(obj["document"]==sha(t.parent/"exchange/document.json") and obj["signed_mail"]==sha(t.parent/"exchange/outbox.json"),"delivery binding")
    check(subprocess.run([ssl,"dgst","-sha256","-verify",t/"receipt.pem","-signature",sig],input=op,capture_output=True,timeout=10).returncode==0,"invalid operation")
    return digest(op)
class Window:
    def __init__(self,root,pool,runid,isolated):
        self.root=root
        self.pool=pool
        self.runid=runid
        self.isolated=isolated
        self.stack=ExitStack()
        self.last=0
        self.history=[]
        self.active=None
        self.directory=root/"operations/f03-role-install"
        self.directory.mkdir(parents=True)
        self.source=sha(ENV/"manifest.json")
    def ready(self,n):
        check(n==self.last+1 and self.active is None,"window not released")
        if n==2:
            x=self.root/"round-1"
            t=x/"technical"
            check(self.history[0]["operation"]==validate_operation(t,(t/"operation.json").read_bytes(),t/"operation.sig",self.pool.tool,1,x/"scope.json"),"old operation")
    def install(self,p):
        files={}
        def add(key,b):
            check(b"PRIVATE KEY-----" not in b and key.split("/")[0] in ROLES,"role data")
            path=self.directory/key
            path.parent.mkdir(exist_ok=True)
            with path.open("xb") as f:f.write(b)
            files[key]=digest(b)
        for role,(_,entry) in ROLES.items():add(role+"/"+entry,(H/entry).read_bytes())
        for role,name,src in [("n772","receive.py","institutions/F03/receive.py"),("n772","consume.py","consume.py"),
                    ("n365","auth.mjs","f03_recovery/auth.mjs"),("n304","rehearse.py","f03_recovery/rehearse.py")]:
            add(role+"/"+name,(ENV/src).read_bytes())
        add("n772/handoff.py",(H/"handoff.py").read_bytes())
        add("n365/retrieve.mjs",(H/"retrieve.mjs").read_bytes())
        add("n772/sender.pem",(p/"exchange/sender.pem").read_bytes())
        desk=(p/"nodes/svc-custody-desk/unit/signer.pem").read_bytes()
        check(digest(desk)==read(self.root/"role-identities.json")["signers"]["custody-desk"],"desk enrollment")
        add("n772/custody.pem",desk)
        for key in ("operator.pem","mandate.pem","settlement.pem"):
            data=(p/"nodes/n365/batch-auth"/key).read_bytes()
            add("n365/"+key,data)
            if key=="settlement.pem":add("n304/"+key,data)
        store(self.directory/"manifest.json",files)
        opts=SimpleNamespace(isolated=self.isolated,
                             python_image=LOCAL_IMAGES["python"],node_image=LOCAL_IMAGES["node"])
        images=resolve_images(opts)
        from f03_roles.private_link import allocate,confirm
        check(images,"private network required")
        self.bridge=allocate(self.stack)
        opts.network=self.bridge["id"]
        opts.network_name=self.bridge["name"]
        self.roles={k:Role(self.stack,self.directory,k,opts,images,{x.split("/",1)[1]:v for x,v in files.items() if x.startswith(k+"/")}) for k in ROLES}
        confirm(self.bridge,self.roles)
        witness_isolation(self.roles)
        a,b=[self.roles[name].info["signer"] for name in ("n772","n365")]
        check(a!=b,"shared signer")
        endpoint=self.roles['n772'].info['listener']
        check(endpoint['address']==self.roles['n772'].info['runtime']['inside'],'server binding')
        assigned=self.roles['n365'].info['runtime']['inside']
        check(self.roles['n772'].call({'peer':assigned})['registered']==assigned,'peer enrollment')
        client=self.roles["n365"].call({"office":a,"listener":endpoint})
        machine=self.roles["n304"].call({"authority":b})
        check(client["enrolled"]==digest(dec(a)) and machine["enrolled"]==digest(dec(b)),"wrong enrollment")
        self.trust=dict(exchange=client,reconciliation=machine)
    def before(self,n,p):
        self.ready(n)
        check(p==self.root/f"round-{n}" and (n!=1 or not (self.root/"round-2").exists()),"future business inputs already present")
        self.active=n
        if n==1:
            self.install(p)
        t=p/"technical"
        check(not (t/"operation.json").exists() and read(t/"f03-recovery.json")["run_id"]==self.runid,"seal order or mixed run")
        a=p/"nodes/n365/batch-auth"
        r=p/"nodes/n304/rehearsal"
        x=p/"exchange"
        check(sha(self.directory/"n772/sender.pem")==sha(x/"sender.pem"),"unexpected sender rollover")
        for key in ("operator.pem","mandate.pem","settlement.pem"):
            check(sha(self.directory/"n365"/key)==sha(a/key),"unexpected identity rollover")
        check(sha(self.directory/"n772/custody.pem")==sha(p/"nodes/svc-custody-desk/unit/signer.pem"),"desk signer changed")
        files=dict(issued=p/"transactions/custody-desk.json",
                   mail=x/"inbox.json",custody=p/"transactions/custody-desk.input.json",report=p/"transactions/dvp-book.json",
                  operator=a/"operator-approved.json",mandate=p/"nodes/n931/mandate-gate/decisions.json",
                  local_grant=r/f"rehearsal-{n}.json")
        info=dict(stage=n,original=read(t/"f03-identity.json")["reconciliation"],document=sha(x/"document.json"),
            permit_payload=read(files["local_grant"])["payload"],
            approved=table(a/"attestations.sqlite","SELECT * FROM approved ORDER BY stage",True),
            orders=table(r/"rehearsal.sqlite","SELECT stage,order_id FROM production_orders ORDER BY stage,order_id"),
            rehearsal=table(r/"rehearsal.sqlite","SELECT stage,report_digest FROM rehearsal ORDER BY stage"))
        frame={k:enc(v.read_bytes()) for k,v in files.items()}
        actual=exercise(self.roles,info,frame)
        proof=dict(stage=n,run=self.runid,source=self.source,container=self.isolated,roles={k:v.info for k,v in self.roles.items()},
                   bridge=self.bridge,trust=self.trust,role_manifest=sha(self.directory/"manifest.json"),scope=sha(p/"scope.json"),
                   inputs={f.relative_to(p).as_posix():sha(f) for f in files.values()},
                   predecessor=self.history[-1] if self.history else None,observed=actual)
        store(t/"f03-separate-release.json",proof)
    def after(self,n,p):
        check(self.active==n and self.last==n-1,"seal not pending")
        t=p/"technical"
        op=(t/"operation.json").read_bytes()
        validate=lambda b:validate_operation(t,b,t/"operation.sig",self.pool.tool,n,p/"scope.json")
        done=validate(op)
        self.history.append(dict(stage=n,operation=done,signature=sha(t/"operation.sig"),release=sha(t/"f03-separate-release.json")))
        self.last=n
        self.active=None
    def close(self):
        self.stack.close()
        if self.last==2:
            store(self.root/"operations/f03-closure.json",dict(run=self.runid,history=self.history,
                    bridge=self.bridge,clean_worker_exit=True,roles={k:v.info for k,v in self.roles.items()}))
