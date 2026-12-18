"""Existing primary relay and excluded second-round recovery node."""
import base64,hashlib,json,shutil,subprocess,sys
from pathlib import Path
from fleet import check,digest,files,read,store

def run(*a,cwd):
    p=subprocess.run(a,cwd=cwd,capture_output=True,timeout=15)
    check(p.returncode==0,(a[0],p.stderr[-1200:]))
    return p.stdout

def apply(pool,n,out,tool):
    host=pool.host("n198")
    rel=host.work/"dr-relay"
    rel.mkdir(exist_ok=True)
    doc=out/"exchange/document.json"
    original_seal=out/"exchange/detached.sig"
    if n==2:
        pool.dr_endpoint.close()
        prev=read(out.parent/"round-1"/"references"/"f01-dr.json")
        rx=pool.hosts["n360"].work/"dr-receiver"
        unchanged=digest(rx/"retained-settlement.json")==prev["receiver"]["settlement_sha256"]
        check(unchanged and not (out/"nodes/n360").is_dir(),"recovery scope changed")
        store(rel/"outbox.json",dict(stage=n,settlement_sha256=digest(doc),routing="withheld-receiver-out-of-scope"))
        result=dict(round=n,relay_event="local-outbox-only",receiver_scope="not_sampled",
                    last_verified_digest=prev["receiver"]["settlement_sha256"],internal_history_unchanged=unchanged,
                    receiver_contacted=False,scope_assertion="no R2 receiver observation; no inference about service availability")
        copy_selected(out,[(host.name,"dr-relay",rel)])
        store(out/"references"/"f01-dr.json",result)
        return None
    receiver=pool.host("n360")
    rx=receiver.work/"dr-receiver"
    rx.mkdir()
    source=Path(__file__).with_name("f01_dr_receiver.py")
    shutil.copyfile(source,rx/"receive.py")
    shutil.copyfile(out/"exchange/sender.pem",rx/"signed-settlement-public.pem")
    owner=pool.plant.leaf("drOwner","operator","dr-owner","A",[],"EC","F01 fixture DR incident owner")
    (rx/"incident-owner-public.pem").write_bytes(run(tool,"x509","-in",owner["leaf"],"-pubkey","-noout",cwd=rx))
    crt=pool.plant.leaf("drRelay","site","dr-relay","A",["dr-primary.test"],"EC","dr-primary.test")
    endpoint=pool.reserve(host.name,"dr-relay","dr-primary.test")
    endpoint.der=crt["meta"]["cert"]
    body=json.dumps(dict(stage=n,document=base64.b64encode(doc.read_bytes()).decode("ascii"),
                         signature=base64.b64encode(original_seal.read_bytes()).decode("ascii")),separators=(",",":")).encode()
    (rel/"outbox.json").write_bytes(body)
    shutil.copyfile(crt["leaf"],rel/"listener.crt")
    shutil.copyfile(crt["ca"],rx/"relay-anchor.crt")
    store(rx/"receiver.json",dict(stage=n,relay=endpoint.peer,receiver_ip=receiver.ip))
    endpoint.host.send("sites",alias=endpoint.role,mapping={endpoint.name:dict(
        chain=crt["chain"].read_text("ascii"),key=crt["key"].read_text("ascii"),stage=n,body=base64.b64encode(body).decode("ascii"))})
    actual=json.loads(run(sys.executable,"-I","-B",rx/"receive.py",tool,cwd=rx))
    calls=endpoint.host.send("traffic",alias=endpoint.role)
    check(len(calls)==1 and calls[0]["sha256"]==actual["package_sha256"] and actual["settlement_sha256"]==digest(doc),"DR wire digest")
    check(actual["transfer_acknowledged"] and not actual["opening_authorized"] and not actual["trial_restore_performed"],"transfer must not open")
    # Positive/negative trial control on separate working copies, not another
    # production-like transfer. The controls intentionally resend R1 only.
    controls={}
    for label,hashval in [("matching",digest(doc)),("wrong_digest","0"*64)]:
        test=receiver.work/("trial-"+label)
        shutil.copytree(rx,test)
        permit=test/"permit.json";sig=test/"permit.sig"
        store(permit,dict(action="trial-restore",settlement_sha256=hashval,stage=n))
        run(tool,"dgst","-sha256","-sign",owner["key"],"-out",sig,permit,cwd=test)
        ans=json.loads(run(sys.executable,"-I","-B",test/"receive.py",tool,permit,sig,cwd=test))
        check(ans["trial_restore_performed"]==(label=="matching") and not ans["opening_authorized"],"DR permit scope")
        controls[label]=ans
    trace=endpoint.host.send("traffic",alias=endpoint.role)
    check(len(trace)==3 and len({row["trace"] for row in trace})==3 and trace[:1]==calls,"DR request identity")
    for wire,receipt in zip(trace,[actual,controls["matching"],controls["wrong_digest"]],strict=True):
        check(wire["trace"]==receipt["trace"] and wire["tls"]==receipt["tls"] and wire["route"]=="/archive/1"
              and wire["sha256"]==receipt["package_sha256"] and wire["client"]==receiver.ip,"DR server chain")
    store(out/"references"/"f01-dr-wire.json",dict(receiver=receiver.name,relay=host.name,requests=trace))
    copy_selected(out,[(host.name,"dr-relay",rel),(receiver.name,"dr-receiver",rx)])
    witness=out/"references"/"f01-dr-trial-controls"
    witness.mkdir()
    for label in controls:
        actual_trial=receiver.work/("trial-"+label)
        case=witness/label;case.mkdir()
        for name in ("permit.json","permit.sig"):
            shutil.copyfile(actual_trial/name,case/name)
        if label=="matching":
            shutil.copyfile(actual_trial/"trial/restored-settlement.json",case/"restored-settlement.json")
    store(out/"references"/"f01-dr.json",dict(round=n,relay=endpoint.peer,receiver=actual,
         actual_transfer_server=calls,controls=controls,receiver_scope="sampled",opening_permit_issued=False))
    pool.dr_endpoint=endpoint
    return dict(**endpoint.peer,node=endpoint.host.name,alias=endpoint.role)

def copy_selected(out,items):
    v=read(out/"volumes.json")
    for host,label,path in items:
        dest=out/"nodes"/host/label
        shutil.copytree(path,dest)
        v["selected"].setdefault(host,[]).append(label)
        v["retained"].setdefault(host,{})[label]=files(path)
    store(out/"volumes.json",v)

