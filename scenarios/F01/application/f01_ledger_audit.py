import base64,hashlib,json,shutil,subprocess,sys
from pathlib import Path
from fleet import check,digest,files,read,store

def apply(pool,n,out,tool):
    ledger=pool.host("n657")
    witness=pool.host("n287")
    a=ledger.work/"deposit-workflow"
    b=witness.work/"deposit-reconciliation"/f"r{n}"
    b.mkdir(parents=True)
    shutil.copyfile(Path(__file__).with_name("f01_ledger_audit_worker.py"),b/"audit.py")
    origin=a/"deposits.sqlite"
    shutil.copyfile(origin,b/"received.sqlite")
    current=read(a/"posting-receipt.json")
    step=pool.flow["steps"][n-1]
    batch=step["input"]["batch"]
    payload=json.dumps(dict(stage=n,batch=batch,ledger_sha256=digest(origin),posting_event=current["event"]),separators=(",",":")).encode()
    peer=getattr(pool,"ledger_attestation",None)
    if peer is None:peer=pool.ledger_attestation=pool.reserve(ledger.name,"ledger-attestation","ledger-attestation.test")
    crt=pool.plant.leaf("ledgeraudit"+str(n),"site","ledger-audit-"+str(n),"A",[peer.name],"EC",peer.name)
    peer.der=crt["meta"]["cert"]
    peer.host.send("sites",alias=peer.role,mapping={peer.name:dict(chain=crt["chain"].read_text("ascii"),
         key=crt["key"].read_text("ascii"),stage=n,body=base64.b64encode(payload).decode("ascii"))})
    shutil.copyfile(crt["leaf"],a/"audit-source.crt")
    # Deposits' original snapshot was retained before the new attestation certificate.
    # Add only the newly installed public leaf; do not replace existing artifact bytes.
    orig_copy=out/"nodes/n657/deposit-workflow"
    shutil.copyfile(a/"audit-source.crt",orig_copy/"audit-source.crt")
    shutil.copyfile(crt["ca"],b/"ledger-peer-root.crt")
    store(b/"audit-peer.json",dict(peer=peer.peer,receiver_ip=witness.ip,stage=n,batch=batch))
    def run(*flags):
        task=subprocess.run([sys.executable,"-I","-B",b/"audit.py",*flags],cwd=b,capture_output=True,timeout=15)
        check(task.returncode==0,task.stderr[-1500:])
        return json.loads(task.stdout)
    actual=run()
    contrast=run("--check-control")
    calls=peer.host.send("traffic",alias=peer.role)
    check(len(calls)==2 and all(t["sha256"]==actual["response_sha256"] for t in calls),"ledger client/server attestation")
    check(actual["verified"] and contrast["reason"]=="refused-mismatched-database-digest","ledger copy boundary")
    target=out/"nodes"/witness.name/"deposit-reconciliation"
    shutil.copytree(b,target)
    v=read(out/"volumes.json")
    v["selected"].setdefault(witness.name,[]).append("deposit-reconciliation")
    v["retained"].setdefault(witness.name,{})["deposit-reconciliation"]=files(target)
    v["retained"].setdefault(ledger.name,{})["deposit-workflow"]=files(orig_copy)
    store(out/"volumes.json",v)
    step["context"]["deposit_ledger_reconciliation"]=actual
    store(out/"references"/"f01-independent-ledger-audit.json",dict(round=n,source=ledger.name,auditor=witness.name,endpoint=peer.peer,
          retained_db_sha256=digest(target/"received.sqlite"),actual=actual,control=contrast,server=calls))
    return dict(**peer.peer,node=peer.host.name,alias=peer.role)

