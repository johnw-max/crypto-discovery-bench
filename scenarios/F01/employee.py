"""n498's only signing route. No server, image pull, real credentials or mounted CA material."""
from checks import *
from deployment import docker, local_env
import threading,queue,re,shutil,secrets

from settings import IMAGE
UID=65498
PROGRAM=KIT/"f01_staff_materials/operator.mjs"

def local_image():
    image=json.loads(docker("image","inspect",IMAGE))[0]
    need(image["Os"]=="linux" and image["Id"]==IMAGE and not image["Config"].get("Volumes"),"wrong local employee image")
    return IMAGE

def isolated_role(role):
    jobs={"n498":(UID,PROGRAM,"sign","bench.f01.staff"),"n129":(65129,KIT/"closing-control.mjs","day","bench.f01.close")}
    return jobs[role]
def command(token,folder,n,role="n498"):
    uid,script,slug,label=isolated_role(role)
    need(n in (1,2) and re.fullmatch("f01-"+slug+"-[0-9a-f]{16}",token),"invalid staff scope")
    need(folder.name==role and directory(folder)=={script.name:digest(script)},"unexpected signing material")
    return [DOCKER,"--host",PIPE,"run","-i","--pull=never","--name",token,"--label",label+"="+token,
            "--network=none","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges","--user",f"{uid}:{uid}",
            "--pids-limit","48","--memory","128m","--cpus","0.5","--tmpfs","/tmp:rw,noexec,nosuid,size=4m,mode=1777",
            "--mount",f"type=bind,source={folder},target=/app,readonly","--entrypoint","node",IMAGE,"/app/"+script.name,str(n)]
def identity(token,hello,n,role="n498"):
    uid,script,slug,label=isolated_role(role)
    item=json.loads(docker("inspect",token))[0]
    host=item["HostConfig"];state=item["State"];conf=item["Config"]
    need(hello["role"]==role and hello["uid"]==uid and hello["program"]==digest(script) and
         hello["stage"]==n and hello["pid"]>0 and hello["node"].startswith("v"),"unexpected signing program")
    need(item["Image"]==IMAGE and state["Running"] and conf["Labels"].get(label)==token and
         conf["User"]==f"{uid}:{uid}" and item["Args"]==["/app/"+script.name,str(n)] and item["Path"]=="node","wrong staff container")
    need(host["NetworkMode"]=="none" and not host["PortBindings"] and host["ReadonlyRootfs"] and
         not host["Privileged"] and "ALL" in host["CapDrop"] and set(host["Tmpfs"])=={"/tmp"},"unsafe employee runtime")
    bind=[x for x in item["Mounts"] if x["Type"]!="tmpfs"]
    need(len(bind)==1 and bind[0]["Type"]=="bind" and bind[0]["Destination"]=="/app" and not bind[0]["RW"] and
         bind[0]["Source"].replace("\\","/").rstrip("/").endswith("/"+role),"unexpected signing mounts")
    return dict(id=item["Id"],uid=uid,stage=n,network="none",published=False,read_only=True,source_only=True,
        image=IMAGE,entry=item["Path"],args=item["Args"],role=hello["role"],program=hello["program"],node=hello["node"])
def staff_files(root,n):
    private=[p for p in root.parent.iterdir() if re.fullmatch(r"institution-[0-9a-z_]{8}",p.name)]
    need(len(private)==1,"active employee install missing")
    who=private[0]/"n498/staff-trust"
    need(who.is_dir() and who.resolve()==who and digest(who/"operator.mjs")==digest(PROGRAM),"staff source drift")
    return who
def decode_request(msg,n,kind):
    lead=f"STAFF {kind} F01 {n} "
    need(isinstance(msg,str) and len(msg)<=4096 and msg.startswith(lead),"wrong native staff phase")
    return json.loads(decode(msg[len(lead):]))
def send_to_host(stream,n,kind,result):
    stream.write(dump(dict(kind=kind,stage=n,result=result))+b"\n");stream.flush()
def verify_challenge(raw,statement,document,n):
    x=json.loads(raw)
    need(isinstance(x.get("nonce"),str) and re.fullmatch("[a-f0-9]{64}",x["nonce"]) and x==dict(
         scope="F01/employee/enrollment",stage=n,nonce=x["nonce"],approval=sha(statement),document=sha(document)),"staff challenge mismatch")
    claim=json.loads(statement);payload=json.loads(document)
    need(payload["stage"]==n and payload["name"]=="n786" and claim==dict(role="filing-operator",action="approve-filing",stage=n,
         batch=payload["document"]["batch"],settlement_sha256=sha(document)),"wrong original approval")
def altered(statement):
    # Change only the declared settlement digest. Do not modify the original.
    old=json.loads(statement)["settlement_sha256"].encode("ascii")
    need(statement.count(old)==1 and old!=b"0"*64,"approval digest not unique")
    return statement.replace(old,b"0"*64)
def keyproof(pub,challenge,proof):
    need(len(pub)==91 and pub[:26].hex()=="3059301306072a8648ce3d020106082a8648ce3d030107034200","wrong public enrollment algorithm")
    with tempfile.TemporaryDirectory(dir=SCRATCH) as temp:
        tmp=Path(temp)
        (tmp/"public.der").write_bytes(pub);(tmp/"proof").write_bytes(proof);(tmp/"nonce").write_bytes(challenge)
        need(ssl("dgst","-sha256","-keyform","DER","-verify",tmp/"public.der","-signature",tmp/"proof",tmp/"nonce").returncode==0,
            "proof of public key possession rejected")
def issue(token,proc,reply,stream,mailbox,request,root,n,staff,wd,checkpoint):
    document=(root/f"round-{n}/exchange/document.json").read_bytes()
    statement=(staff/"filing-approval.json").read_bytes()
    raw=decode(request["challenge"])
    verify_challenge(raw,statement,document,n)
    def call(action,**fields):
        proc.stdin.write(dump(dict(action=action,stage=n,**fields))+b"\n")
        proc.stdin.flush()
        return reply()
    hello=reply()
    checkpoint["identity"]=identity(token,hello,n)
    auth=call("enroll",challenge=request["challenge"])
    need(set(auth)=={"public_der","proof","challenge"} and sha(raw)==auth["challenge"] and
         hello["public_sha256"]==sha(decode(auth["public_der"])),"different signer")
    keyproof(decode(auth["public_der"]),raw,decode(auth["proof"]))
    checkpoint.update(enrollment=auth,challenge=request["challenge"],identity_proven_ns=time.monotonic_ns())
    send_to_host(stream,n,"KEY",auth)
    enrolled=decode_request(mailbox.get(timeout=50),n,"CERT")
    crt=staff/"operator.crt"
    need(enrolled=={"certificate":digest(crt)},"wrong newly issued certificate")
    leaf=ssl("x509","-in",crt,"-outform","DER")
    need(leaf.returncode==0 and leaf.stdout,"invalid operator certificate")
    pk=ssl("x509","-in",crt,"-pubkey","-noout")
    need(pk.returncode==0 and decode("".join(pk.stdout.decode("ascii").strip().splitlines()[1:-1]))==decode(auth["public_der"]),"issued certificate mismatch")
    wrong=altered(statement)
    packet=dict(certificate=b64(leaf.stdout),document=b64(document))
    denied=call("sign",statement=b64(wrong),**packet)
    need(denied==dict(stage=n,approved=False,reason="statement-digest-mismatch",statement=sha(wrong),issued=0),"incorrect authorization control")
    checkpoint.update(certificate_sha256=digest(crt),declined=denied,declined_ns=time.monotonic_ns())
    signed=call("sign",statement=b64(statement),**packet)
    need(set(signed)=={"stage","issued","statement","document","certificate","signature"} and signed["stage"]==n and
         signed["issued"]==1 and signed["document"]==sha(document) and signed["statement"]==sha(statement) and
         signed["certificate"]==sha(leaf.stdout),"changed signed envelope")
    keyproof(decode(auth["public_der"]),statement,decode(signed["signature"]))
    checkpoint.update(signed_ns=time.monotonic_ns(),result=signed)
    need(digest(wd/"n498/operator.mjs")==digest(PROGRAM),"installed signer changed")
    return signed

def deliver(root,n,msg,stream,mailbox):
    req=decode_request(msg,n,"KEY")
    no_future(root,n)
    dest=root.parents[1]/"employee"
    if n==1:dest.mkdir()
    stage=dest/f"signer-r{n}.json"
    need(dest.is_dir() and not stage.exists(),"duplicate employee window")
    staff=staff_files(root,n)
    token="f01-sign-"+secrets.token_hex(8)
    checkpoint=dict(stage=n,token=token,issued_ns=time.monotonic_ns())
    label="label=bench.f01.staff="+token
    def owned():return docker("ps","-a","--filter",label,"--format","{{.Names}}").splitlines()
    try:
        with tempfile.TemporaryDirectory(dir=dest) as work:
            wd=Path(work);(wd/"empty-client").mkdir();folder=wd/"n498";folder.mkdir()
            shutil.copyfile(staff/"operator.mjs",folder/"operator.mjs")
            proc=subprocess.Popen(command(token,folder,n),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=local_env(wd),cwd=wd)
            inbound=queue.Queue()
            def pump():
                try:
                    for line in proc.stdout:inbound.put(line)
                finally:inbound.put(None)
            waiter=threading.Thread(target=pump,daemon=True);waiter.start()
            def reply():
                value=inbound.get(timeout=40)
                if not value:
                    diagnostic=proc.stderr.read(420).decode("utf8","replace") if proc.poll() is not None else ""
                    raise ValueError("signer stopped without reply "+diagnostic)
                return json.loads(value)
            try:
                signed=issue(token,proc,reply,stream,mailbox,req,root,n,staff,wd,checkpoint)
                proc.stdin.close()
                need(proc.wait(timeout=25)==0 and inbound.get(timeout=5) is None,"incomplete signer exit")
            finally:
                if not proc.stdin.closed:
                    try:proc.stdin.close()
                    except OSError:pass
                if token in owned():docker("rm","-f",token)
                proc.wait(timeout=20);waiter.join(4);proc.stdout.close();proc.stderr.close()
                checkpoint.update(exit=proc.returncode,remaining=owned(),cleaned_ns=time.monotonic_ns())
            need(checkpoint["remaining"]==[] and proc.returncode==0,"isolated signer did not cleanly exit")
        no_future(root,n)
        pin=record(stage,checkpoint)
        send_to_host(stream,n,"CERT",signed)
        print("employee n498",n,pin,"handed to native verifier",flush=True)
        return pin
    except Exception as exc:
        record(dest/f"failed-r{n}.json",dict(reason=str(exc)[:600],prior=checkpoint))
        raise
