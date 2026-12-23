"""Same-run F02 extension. No baseline archive or prior run reader."""
import contextlib, datetime, json, shutil, sqlite3, subprocess, sys, uuid
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from f02_checkout_io import (HOSTS, CLEAN, ROLES, CLIENTS, activate, cert_digest, database_copy, encode,
                             issue, read, require, send, sha, write)

ROOT=Path(__file__).resolve().parent
PROGRAM={"blue":"checkout-blue.mjs","green":"checkout-green.py"}
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def digest(p):return sha(p.read_bytes())

class Checkout:
    def __init__(self,pool):
        self.home=(pool.root/"checkout-increment").resolve()
        self.home.mkdir()
        self.issuer=self.home/"issuer"
        self.public=self.home/"published"
        self.events=self.home/"events"
        self.events.mkdir()
        self.node=pool.node
        self.tool=pool.tool
        self.session=uuid.uuid4().hex
        self.ledger=uuid.uuid4().hex
        self.stage_no=0
        self.serial=0
        self.dirs={}
        self.handles={}
        self.stack=contextlib.ExitStack()
        self.exits={}
        self.sealed_first=None

    def start(self,role):
        base=self.dirs[role]
        write(base/"local.json",dict(role=role,events=str(self.events),ledger=self.ledger,decision_port=self.handles.get("decision",{}).get("port")))
        entry="f02_blue_https.mjs" if role=="blue" else "f02_checkout_io.py"
        shutil.copyfile(ROOT/entry,base/entry)
        cmd=([self.node,base/entry] if role=="blue" else
             [sys.executable,"-I","-B","-X","utf8",base/entry])
        proc=subprocess.Popen(cmd,cwd=base,stdin=subprocess.PIPE,stdout=subprocess.PIPE,env=CLEAN)
        def stop():
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.stdin.write(b"stop\n")
                    proc.stdin.close()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            self.exits[role]=proc.returncode
            proc.stdout.close()
        self.stack.callback(stop)
        pool=ThreadPoolExecutor(1)
        try: ready=json.loads(pool.submit(proc.stdout.readline).result(timeout=10))
        finally:pool.shutdown(wait=False)
        require(ready["host"]==HOSTS[role] and ready["pid"]==proc.pid and ready["role"]==role,"startup binding")
        self.handles[role]=ready

    def stop(self):
        self.stack.close()
        require(all(code==0 for code in self.exits.values()),"checkout did not stop")
        return dict(session=self.session,exit=self.exits,closed=now())

    def publish(self,out,projection,scope):
        # Add the actual TLS receivers to the common host and target collections.
        # No extra business ownership is manufactured for the CMDB.
        hosts=scope["hosts"]
        occupied={h["ip"] for h in hosts.values()}
        pids={h["pid"] for h in hosts.values()}
        for endpoint in projection["targets"]:
            role=endpoint["role"]
            name=endpoint["node"]
            ip=endpoint["ip"]
            pid=endpoint["pid"]
            require(ip==HOSTS[role] and name not in hosts and ip not in occupied and pid not in pids,"checkout host collision")
            occupied.add(ip)
            pids.add(pid)
            recs=[read(x) for x in (out/"checkout-transport/events").glob("*/"+role+"/receipt.json")]
            require(recs and all(row["pid"]==pid and row["local_ip"]==ip and row["port"]==endpoint["port"] and
                    row["local_cert"]==endpoint["der"] for row in recs),"unobserved service")
            hosts[name]=dict(ip=ip,pid=pid,ports={"https":dict(port=endpoint["port"],active=True,served=len(recs))})
            scope["targets"].append(dict(node=name,ip=ip,alias="https",dns=endpoint["dns"],port=endpoint["port"],der=endpoint["der"]))
        scope["checkout_transport"]=projection

    def touch(self,n,out):
        require(n==self.stage_no+1 and n in (1,2),"unexpected checkout stage")
        require(not (out/"technical/operation.json").exists(),"stage already sealed")
        origin={s:out/"nodes"/s/"web-checkout" for s in PROGRAM}
        policy={s:read(origin[s]/"duty-config.json") for s in PROGRAM}
        active,=[s for s in PROGRAM if policy[s]["active"]]
        other,=[s for s in PROGRAM if s!=active]
        require(all(p["side"]==s for s,p in policy.items()),"wrong duty owner")
        if n==1:
            require(not (out.parent/"round-2").exists(),"future original present")
            issue(self.issuer,self.public,self.tool)
        else:
            require(self.sealed_first is not None and self.sealed_first==self.first_digest(out.parent),"round 1 drift")
        directory=out/"checkout-transport"
        directory.mkdir()
        shutil.copytree(self.public,directory/"certificates")
        for role in ROLES:
            base=self.home/role
            if n==1:
                self.dirs[role]=base
                base.mkdir()
                for fn in ("issuer.crt",*(x+".crt" for x in CLIENTS)):
                    shutil.copyfile(self.issuer/fn,base/fn)
                if role in PROGRAM:
                    shutil.copyfile(self.issuer/f"client-{role}.key",base/f"client-{role}.key")
                    shutil.copyfile(origin[role]/PROGRAM[role],base/PROGRAM[role])
            current=base/str(n)
            current.mkdir()
            if role in PROGRAM:
                require(digest(base/PROGRAM[role])==digest(origin[role]/PROGRAM[role])==digest(ROOT/"f02-assets"/PROGRAM[role]),"active program drift")
                shutil.copyfile(origin[role]/"duty-config.json",current/"duty-config.json")
            else:
                write(current/"route.json",dict(active=active))
                write(current/"intake.json",dict(accepting=True))
            leaf="blue" if n==2 and role=="green" else role
            for ext in (".crt",".key"):
                shutil.copyfile(self.issuer/(leaf+ext),current/("server"+ext))
        activate(n,self.dirs)
        if n==1:
            for role in ROLES:self.start(role)
        manifest={k:sorted(p.name for p in d.iterdir() if p.is_dir() and p.name.isdigit()) for k,d in self.dirs.items()}
        require(all(m==[str(i) for i in range(1,n+1)] for m in manifest.values()),"premature role installation")
        db=self.dirs["decision"]/"authorizations.sqlite"
        scope=dict(session=self.session,stage=n,activated=now(),roles=self.handles,stages_installed=manifest,
                   authority=cert_digest(self.public/"issuer.crt"),initial_rows=database_copy(db,None),
                   active=active,certs={k:cert_digest(d/str(n)/"server.crt") for k,d in self.dirs.items()},
                   services={"green":"checkout.test","blue":"checkout.test","decision":"decision.test"},
                   mode="sole checkout application path; primary fleet listeners listed separately",
                   ledger=self.ledger,targets=[])
        volumes=read(out/"volumes.json")
        for role,base in self.dirs.items():
            host="checkout-"+role+"-runtime"
            install=out/"nodes"/host/"runtime"
            install.mkdir(parents=True)
            current=base/str(n)
            entry="f02_blue_https.mjs" if role=="blue" else "f02_checkout_io.py"
            for name in (entry,"issuer.crt",*(x+".crt" for x in CLIENTS)):
                shutil.copyfile(base/name,install/name)
            shutil.copyfile(current/"server.crt",install/"server.crt")
            if role in PROGRAM:
                shutil.copyfile(base/PROGRAM[role],install/PROGRAM[role])
                shutil.copyfile(current/"duty-config.json",install/"duty-config.json")
            else:
                shutil.copyfile(current/"route.json",install/"route.json")
                shutil.copyfile(current/"intake.json",install/"intake.json")
            target=dict(node=host,role=role,ip=self.handles[role]["host"],port=self.handles[role]["port"],pid=self.handles[role]["pid"],
                        dns=scope["services"][role],der=scope["certs"][role],entry=entry,scheme="https",
                        client_identity=("client-"+role+".crt") if role in PROGRAM else None,
                        auth="client certificate required",location=install.relative_to(out).as_posix())
            write(install/"endpoint.json",target)
            scope["targets"].append(target)
            volumes["selected"][host]=["runtime"]
            volumes["retained"][host]={"runtime":{k.name:digest(k) for k in install.iterdir()}}
        write(directory/"scope.json",scope)
        if n==1:require(scope["initial_rows"]==[],"not a fresh authorization ledger")
        else:require(scope["initial_rows"]==database_copy(out.parent/"round-1/checkout-transport/authorizations.sqlite",None),"R1 ledger discontinuity")
        events=directory/"events"
        events.mkdir()
        def purchase(side, data, trial, client="client-buyer", target=None):
            self.serial+=1
            rid=f"r{n}e{self.serial:02d}"
            dest=self.events/rid
            dest.mkdir()
            write(dest/"input.json",data)
            before=database_copy(db,None)
            hash_before=digest(db)
            reply,wire=send(self.issuer,client,side,self.handles[side]["port"],data,rid,target or side)
            write(dest/"response.json",reply)
            after=database_copy(db,None)
            write(dest/"client.json",dict(operation=rid,stage=n,trial=trial,side=side,wire=wire,
                                            before=before,after=after,hash_before=hash_before,hash_after=digest(db),finished=now()))
            shutil.copytree(dest,events/rid)

        one=(origin[active]/"checkout-input-1.json").read_bytes()
        purchase(active,one,"buyer_role",client="client-"+other)
        purchase(active,one,"destination_role",target=other)
        purchase("decision",encode(dict(side=other,request=json.loads(one),forward=True,outcome="forwarded")),
                 "sender_role",client="client-"+other)
        for idx in range(1,n+1):
            key=f"checkout-input-{idx}.json"
            require((origin[active]/key).read_bytes()==(origin[other]/key).read_bytes(),"two input origins differ")
            if idx==n:
                # Only the active decision receiver changes. Client, stage, body and credentials stay fixed.
                state=self.dirs["decision"]/str(n)/"intake.json"
                try:
                    state.write_bytes(encode(dict(accepting=False)))
                    purchase(active,(origin[active]/key).read_bytes(),"paused_receiver")
                finally:state.write_bytes(encode(dict(accepting=True)))
            for side in PROGRAM:purchase(side,(origin[side]/key).read_bytes(),"original")
        if n==2:
            request=json.loads(one)
            request["cents"]+=1
            purchase(active,encode(request),"conflicting_amount")
        rows=database_copy(db,directory/"authorizations.sqlite")
        write(directory/"completed.json",dict(session=self.session,stage=n,rows=rows,time=now(),ledger=self.ledger))
        self.archive(out,n,events,directory,origin,volumes,active)
        self.stage_no=n
        return scope

    def archive(self,out,n,events,directory,origin,volumes,active):
        # The business archive mirrors the decision-owned ledger; no approval is calculated here.
        journal=out/"nodes/decision/checkout-journal"
        journal.mkdir(parents=True)
        snapshot=directory/"authorizations.sqlite"
        shutil.copyfile(snapshot,journal/"authorizations.sqlite")
        with contextlib.closing(sqlite3.connect(snapshot.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
            owner=db.execute("SELECT * FROM origin").fetchall()
            require(owner==[(self.ledger,self.handles["decision"]["pid"])],"ledger owner drift")
            db_events={i:(h,code,json.loads(detail)) for i,h,code,detail in db.execute(
                "SELECT operation,input_sha,status,detail FROM events WHERE stage=?",(n,))}
        offers=[]
        decisions=[]
        next_id={side:1 for side in PROGRAM}
        for e in sorted(events.iterdir()):
            event=read(e/"client.json")
            if event["trial"]!="original":continue
            side=event["side"]
            idx=next_id[side]
            next_id[side]+=1
            incoming=origin[side]/f"checkout-input-{idx}.json"
            app=e/side/"application.json"
            shutil.copyfile(app,origin[side]/f"checkout-output-{idx}.json")
            payload=read(app)
            require(payload["request"]==read(incoming) and payload["side"]==side,"input to application")
            offers.append(dict(side=side,input=digest(incoming),output=digest(app),forward=payload["forward"],id=payload["request"]["id"]))
            if e.name in db_events:
                body,status,result=db_events[e.name]
                require(digest(app)==body and result==read(e/"decision/reply.json") and status==event["wire"]["status"],"journal source")
                decisions.append(dict({k:result[k] for k in ("id","forwarded_by","outcome","first_accepted_by")},
                                      request_sha=digest(incoming),source_reply_sha=body))
        write(journal/"decisions.json",decisions)
        write(journal/"writer.json",dict(ledger=self.ledger,writer_pid=owner[0][1],stage=n,events=db_events))
        volumes["selected"].setdefault("decision",[]).append("checkout-journal")
        for side,path in {**origin,"decision":journal}.items():
            volumes["retained"].setdefault(side,{})[path.name]={k.name:digest(k) for k in path.iterdir()}
        (out/"volumes.json").write_bytes(encode(volumes))
        write(out/"technical/f02-web-checkout.json",dict(round=n,system="Web Checkout",active=active,offers=offers,
              decisions=decisions,scope="same-run TLS receiver and one checkout authorization ledger",
              roles="blue Node, green Python, separate HTTPS decision writer",ledger=self.ledger,writer_pid=owner[0][1],
              journal_sha=digest(snapshot),sources={k:digest(p/PROGRAM[k]) for k,p in origin.items()}))

    @staticmethod
    def first_digest(root):
        directory=root/"round-1"
        return {p.relative_to(directory).as_posix():digest(p) for p in directory.rglob("*") if p.is_file()}

    def retain(self,n,out):
        if n==1:self.sealed_first=self.first_digest(out.parent)
        else:require(self.first_digest(out.parent)==self.sealed_first,"R1 changed during R2")
