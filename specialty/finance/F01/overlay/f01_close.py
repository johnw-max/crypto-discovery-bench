"""The n129 controller is the sole source of the decision forwarded to filing."""
import base64,json,secrets,shutil,subprocess,time
from pathlib import Path
from fleet import check,digest,files,read,store

def checkpoint(pool,n,out,release,pub,context):
    service=pool.host("n129").work/"closing-control"
    service.mkdir(exist_ok=True)
    shutil.copyfile(Path(__file__).with_name("closing-control.mjs"),service/"closing-control.mjs")
    shutil.copyfile(pub,service/"closing-journal.pem")
    src=service/"arrival.json"
    shutil.copyfile(release,src)
    batch=read(out/"exchange/document.json")["document"]["batch"]
    ident=read(out.parent/"role-identities.json")["signers"]
    check(ident["closing-journal"]==digest(pub),"journal registration")
    controls=out/"references"/"f01-closing-controls";controls.mkdir()
    forged=read(src)
    decoded=json.loads(base64.b64decode(forged["payload"]))
    decoded["result"]["closingApproved"]=not decoded["result"]["closingApproved"]
    forged["payload"]=base64.b64encode(json.dumps(decoded,separators=(",",":")).encode()).decode()
    tampered=controls/"modified-package.json";store(tampered,forged)
    nonce=secrets.token_hex(32)
    request=dict(scope="F01/day-end",stage=n,batch=batch,nonce=nonce,pin=ident["closing-journal"],other=ident["report-control"])
    sent=time.monotonic_ns()
    print("CLOSE F01",n,base64.b64encode(json.dumps(request).encode()).decode("ascii"),flush=True)
    packet=json.loads(input())
    check(packet["stage"]==n and packet["role"]=="n129" and packet["nonce"]==nonce,"closing return channel")
    proof=out/"references"/"f01-close-public";proof.mkdir()
    (proof/"auditor.pem").write_bytes(packet["key"].encode("ascii"))
    for key,name in (("payload","decision.json"),("signature","decision.sig")):
        (proof/name).write_bytes(base64.b64decode(packet[key],validate=True))
    proc=subprocess.run([pool.tool,"pkeyutl","-verify","-pubin","-inkey",proof/"auditor.pem","-rawin","-in",proof/"decision.json",
                         "-sigfile",proof/"decision.sig"],cwd=service,capture_output=True,timeout=15)
    check(proc.returncode==0,"unsigned n129 decision")
    verified=time.monotonic_ns()
    decision=read(proof/"decision.json")
    check(all(decision.get(k)==v for k,v in request.items()),"unrelated closing decision")
    live=decision["live"]
    checks=decision["controls"]
    check(live["closing_package_sha256"]==digest(src) and live["batch"]==batch and live["stage"]==n and
          live["approved"]==(n==2) and live["state"]==("eligible" if n==2 else "withheld-by-closing"),"closing scope mismatch")
    check(checks["modified"]["state"]=="wrong-signature" and checks["wrong_round"]["state"]=="wrong-batch-or-round" and
          checks["wrong_batch"]["state"]=="wrong-batch-or-round" and checks["wrong_registration"]["state"]=="unregistered-journal-key"
          and not any(v["approved"] for v in checks.values()),"closing control proof")
    for k,data in checks.items():store(controls/(k.replace("_","-")+"-decision.json"),data)
    (service/"decision.json").write_bytes((json.dumps(live,indent=2)+"\n").encode("utf8"))
    dest=out/"nodes"/"n129"/"closing-control"
    shutil.copytree(service,dest)
    v=read(out/"volumes.json")
    v["selected"].setdefault("n129",[]).append("closing-control")
    v["retained"].setdefault("n129",{})["closing-control"]=files(dest)
    store(out/"volumes.json",v)
    context["context"]["close_control"]=live
    store(out/"references"/"f01-independent-close.json",dict(round=n,host="n129",pinned_journal_key=digest(pub),
          scoped_decision_sha256=digest(service/"decision.json"),live=live,controls=checks,
          auditor=digest(proof/"auditor.pem"),authority=files(proof),requested_ns=sent,verified_ns=verified))

