"""Current-window day-end controller only. No key generation or local decision fallback on the host."""
import queue,secrets,shutil,threading,re
from checks import *
from deployment import docker, local_env
from employee import identity, command, IMAGE

ROLE="n129"
SCRIPT=KIT/"closing-control.mjs"

def prepare_input(root,n,request,directory_path):
    r=root/f"round-{n}"
    arrival=directory_path/"arrival.json"
    pub=directory_path/"closing-journal.pem"
    modified=r/"references/f01-closing-controls/modified-package.json"
    register=read(root/"role-identities.json")["signers"]
    need(request==dict(scope="F01/day-end",stage=n,nonce=request["nonce"],batch=read(r/"exchange/document.json")["document"]["batch"],
        pin=register["closing-journal"],other=register["report-control"]) and re.fullmatch(r"[a-f0-9]{64}",request["nonce"]),"bad day-end request")
    need(digest(arrival)==digest(r/"transactions/closing-journal.json") and
         digest(pub)==digest(r/"nodes/svc-closing-journal/unit/signer.pem")==request["pin"]!=request["other"],"journal handoff")
    need(digest(directory_path/SCRIPT.name)==digest(SCRIPT),"installed n129 program")
    release=read(arrival);replaced=read(modified)
    body=json.loads(decode(release["payload"]))
    need(body["id"]=="closing-journal" and body["stage"]==n and body["inputSHA256"]==digest(r/"transactions/closing-journal.input.json"),"journal bytes")
    body["result"]["closingApproved"]=not body["result"]["closingApproved"]
    need(json.loads(decode(replaced["payload"]))==body and replaced["signature"]==release["signature"],"bad negative source")
    return dict(request,role=ROLE,arrival=b64(arrival.read_bytes()),publicKey=b64(pub.read_bytes()),modified=b64(modified.read_bytes()))

def confirm_message(message,inputs):
    need(set(message)=={"stage","role","nonce","payload","signature","key"} and message["stage"]==inputs["stage"] and
         message["role"]==ROLE and message["nonce"]==inputs["nonce"],"wrong day-end role response")
    payload=decode(message["payload"]);sig=decode(message["signature"])
    key=message["key"].encode("ascii")
    need(key.startswith(b"-----BEGIN PUBLIC KEY-----\n") and len(key)<200 and len(sig)==64,"unexpected public decision format")
    with tempfile.TemporaryDirectory(dir=SCRATCH) as temp:
        d=Path(temp)
        for path,buf in [("decision",payload),("sig",sig),("auditor",key)]:(d/path).write_bytes(buf)
        need(ssl("pkeyutl","-verify","-pubin","-inkey",d/"auditor","-rawin","-in",d/"decision","-sigfile",d/"sig").returncode==0,
            "day-end signature")
    return validate_results(json.loads(payload),inputs)

def validate_results(bundle,inputs):
    stage=inputs["stage"];batch=inputs["batch"]
    need(set(bundle)=={"nonce","scope","stage","batch","pin","other","live","controls"} and
         all(bundle[k]==inputs[k] for k in ("nonce","scope","stage","batch","pin","other")),"wrong challenge")
    def expect(blob,n,b,code):
        body=decode(blob)
        return dict(stage=n,batch=b,closing_package_sha256=sha(body),source_payload_sha256=sha(decode(json.loads(body)["payload"])),
                    state=code,approved=code=="eligible")
    current=inputs["arrival"]
    need(bundle["live"]==expect(current,stage,batch,"eligible" if stage==2 else "withheld-by-closing"),"unexpected close result")
    need(bundle["controls"]==dict(
         modified=expect(inputs["modified"],stage,batch,"wrong-signature"),
         wrong_round=expect(current,3-stage,batch,"wrong-batch-or-round"),
         wrong_batch=expect(current,stage,batch+"-other","wrong-batch-or-round"),
         wrong_registration=expect(current,stage,batch,"unregistered-journal-key")),"missing close controls")
    return bundle

def exchange(root,n,msg,stream):
    lead=f"CLOSE F01 {n} "
    need(isinstance(msg,str) and len(msg)<3000 and msg.startswith(lead),"no live journal submitted")
    request=json.loads(decode(msg[len(lead):]))
    no_future(root,n)
    dest=root.parents[1]/"dayend"
    if n==1:dest.mkdir()
    receipt=dest/f"controller-r{n}.json"
    need(dest.is_dir() and not receipt.exists(),"duplicate day-end")
    live=[p for p in root.parent.iterdir() if re.fullmatch("institution-[a-z0-9_]{8}",p.name)]
    need(len(live)==1,"day-end live path missing")
    work=live[0]/"n129/closing-control"
    need(work.is_dir() and work.resolve()==work,"current day-end role missing")
    info=prepare_input(root,n,request,work)
    role="f01-day-"+secrets.token_hex(8)
    label="label=bench.f01.close="+role
    def owned():return docker("ps","-a","--filter",label,"--format","{{.Names}}").splitlines()
    audit=dict(stage=n,token=role,request=request,issued_ns=time.monotonic_ns(),input_sha256=sha(dump(info)),
               registration=digest(root/"role-identities.json"))
    try:
        with tempfile.TemporaryDirectory(dir=dest) as temp:
            wd=Path(temp);folder=wd/ROLE;folder.mkdir();(wd/"empty-client").mkdir()
            shutil.copyfile(work/SCRIPT.name,folder/SCRIPT.name)
            proc=subprocess.Popen(command(role,folder,n,ROLE),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                   cwd=wd,env=local_env(wd))
            inbound=queue.Queue()
            def pump():
                try:
                    for line in proc.stdout:inbound.put(line)
                finally:inbound.put(None)
            waiter=threading.Thread(target=pump,daemon=True);waiter.start()
            def reply():
                row=inbound.get(timeout=40)
                if not row:
                    detail=proc.stderr.read(400).decode("utf8","replace") if proc.poll() is not None else ""
                    raise ValueError("n129 ended without decision "+detail)
                return json.loads(row)
            try:
                hello=reply()
                audit.update(identity=identity(role,hello,n,ROLE),auditor=sha(hello["signer"].encode("ascii")),enrolled_ns=time.monotonic_ns())
                proc.stdin.write(dump(info)+b"\n");proc.stdin.close()
                answer=reply()
                need(set(answer)=={"payload","signature"},"unexpected decision fields")
                message=dict(answer,key=hello["signer"],role=ROLE,stage=n,nonce=request["nonce"])
                confirm_message(message,info)
                audit.update(signed=message,checked_ns=time.monotonic_ns())
                need(proc.wait(timeout=25)==0 and inbound.get(timeout=5) is None,"unexpected secondary decision")
            finally:
                if not proc.stdin.closed:
                    try:proc.stdin.close()
                    except OSError:pass
                if role in owned():docker("rm","-f",role)
                proc.wait(timeout=20);waiter.join(4);proc.stdout.close();proc.stderr.close()
                audit.update(exit=proc.returncode,remaining=owned(),cleaned_ns=time.monotonic_ns())
            need(audit["remaining"]==[] and proc.returncode==0 and digest(folder/SCRIPT.name)==digest(SCRIPT),"day-end cleanup")
        no_future(root,n)
        seal=record(receipt,audit)
        stream.write(dump(message)+b"\n");stream.flush()
        print("day-end n129",n,seal,"released verified decision",flush=True)
        return seal
    except Exception as exc:
        record(dest/f"failed-r{n}.json",dict(reason=str(exc)[:550],partial=audit))
        raise
