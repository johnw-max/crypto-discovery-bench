"""Bind the current F02 session before plant.sign_scope. No network or private keys."""
import contextlib, csv, ipaddress, hashlib, json, sqlite3, ssl
from pathlib import Path

NAME="f02-current-evidence.json"
FIXED={"decision":"127.0.2.241","blue":"127.0.2.242","green":"127.0.2.243"}
PROGRAM={"blue":"checkout-blue.mjs","green":"checkout-green.py"}
ROOT=Path(__file__).resolve().parent
def read(path): return json.loads(path.read_bytes())
def check(condition,reason):
    if not condition: raise ValueError(reason)
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def der(path):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text("ascii"))).hexdigest()
def rows(path):
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        return [list(x) for x in db.execute("SELECT id,cents,accepted_side FROM approvals ORDER BY id")]
def ordinary(root,registration,n):
    # Intentionally use no checkout_transport subfield. This check starts from
    # normal inventory, TLS targets, hosts, volumes, and materials.
    check(registration["phase"]==n,"ordinary scope stage")
    hosts=registration["hosts"]
    check(len(hosts)==len({h["pid"] for h in hosts.values()})==len({h["ip"] for h in hosts.values()}),"duplicate listener identity")
    check(all(ipaddress.ip_address(h["ip"]).is_loopback for h in hosts.values()),"nonlocal checkout host")
    check(all(hosts[t["node"]]["ip"]==t["ip"] for t in registration["targets"]),"host target disagreement")
    volumes=read(root/"volumes.json")
    with (root.parent/"inventory/names.csv").open(encoding="utf8",newline="") as fp:
        names={(row["name"],row["address"]) for row in csv.DictReader(fp)}
    identified={}
    for role,ip in FIXED.items():
        target,=[t for t in registration["targets"] if t["ip"]==ip]
        name=target["node"]
        check(name=="checkout-"+role+"-runtime" and target["alias"]=="https","ordinary node")
        host=hosts[name]
        ports=host["ports"]["https"]
        check(host["ip"]==ip and ports["active"] and ports["port"]==target["port"] and ports["served"]>0,"unobserved checkout listener")
        check(target["dns"]==("decision.test" if role=="decision" else "checkout.test") and (target["dns"],ip) in names,"name mapping")
        folder=root/"nodes"/name/"runtime"
        endpoint=read(folder/"endpoint.json")
        check(endpoint["role"]==role and host["pid"]==endpoint["pid"] and
              all(target[k]==endpoint[k] for k in ("ip","port","node","dns","der")),"runtime role identity")
        check(der(folder/"server.crt")==target["der"],"wrong listener leaf")
        check(volumes["selected"][name]==["runtime"] and
              volumes["retained"][name]["runtime"]=={q.name:digest(q) for q in folder.iterdir()},"runtime not selected")
        identified[role]=endpoint
    return identified

def stage_scope(root,n):
    live=root/"checkout-transport"
    scope=read(live/"scope.json")
    registration=read(root/"scope.json")
    check(registration["phase"]==scope["stage"]==n and registration["checkout_transport"]==scope,"detached checkout scope")
    check(any(r["node"]=="coast" for r in registration["targets"])==(n==1),"coastal coverage")
    targets=[r for r in registration["targets"] if r["node"] in PROGRAM]
    check({r["node"] for r in targets}==set(PROGRAM) and len({r["der"] for r in targets})==3-n,"pool checkout certificates")
    roles=scope["roles"]
    check(set(roles)=={"decision","blue","green"} and len({r["port"] for r in roles.values()})==3,"transport roles")
    ordinary_view=ordinary(root,{k:registration[k] for k in ("phase","hosts","targets")},n)
    check(ordinary_view=={e["role"]:e for e in scope["targets"]},"private versus common scope")
    original={k:v for k,v in registration["hosts"].items() if k not in {q["node"] for q in ordinary_view.values()}}
    check(len({r["pid"] for r in roles.values()})==3 and not ({r["pid"] for r in roles.values()} & {x["pid"] for x in original.values()}),"transport pid")
    for who,r in roles.items():
        check(r["host"]==FIXED[who] and who==r["role"] and r["pid"]>0 and 0<r["port"]<65536,"transport scope")
        check(scope["stages_installed"][who]==[str(j) for j in range(1,n+1)],"future checkout config")
        key="blue" if n==2 and who=="green" else who
        check(scope["certs"][who]==der(live/"certificates"/(key+".crt")),"transport cert")
    check(scope["authority"]==der(live/"certificates/issuer.crt"),"issuer")
    prior=[] if n==1 else rows(root.parent/"round-1/checkout-transport/authorizations.sqlite")
    check(scope["initial_rows"]==prior,"ledger boundary")
    if n==2:
        first=read(root.parent/"round-1/checkout-transport/scope.json")
        check(all(first[x]==scope[x] for x in ("session","authority","roles","services","ledger")),"restarted checkout")
    return scope

def check_clearing(root,n):
    folder=root/"deployment-proof"
    proof=read(folder/"proof.json")
    r,=proof["rounds"]
    check(r["stage"]==n and r["source_mode"]=="fresh native round","wrong deployment stage")
    check(proof["network"]==dict(private=True,no_host_ports=True),"not isolated")
    boundary=read(root/"technical/f02-container-boundary.json")
    source=root/"nodes/clearing/mtls-release/envelope.json"
    check(boundary["source_path"]=="nodes/clearing/mtls-release/envelope.json" and
          boundary["recipient_path"]=="deployment-proof/reconcile-received.json" and
          boundary["rejected_path"]=="deployment-proof/workshop-received.json","clearing paths")
    check(read(source)["decision_sha"]==digest(root/"technical/f02-payout-signoff.json") and
          r["source"]==boundary["original_sha"]==boundary["observed_sha"]==digest(source),"clearing signoff mismatch")
    from f02_boundary import verify_clearing
    verify_clearing(proof,n,digest(source),folder)
    import f02_intake, f02_assignment
    intake=f02_intake.verify(root,n,r)
    check(boundary['intake']==intake and r['receiver_key']==intake['assigned_key'],'recipient seal')
    control=f02_assignment.verify(root,n,r)
    check(control==boundary['assignment_check'],'task custody and evidence')
    identity=proof["identity_digests"]
    check(set(identity)=={"reconcile","workshop","clearing"} and len(set(identity.values()))==3,"client identity collision")
    check(all(der(folder/(role+".pem"))==h for role,h in identity.items()),"clearing identity")
    check(len(r["clients"])==2 and len(r["server_status"])==3,"clearing exchange count")
    for idx,(who,code) in enumerate((("workshop",404),("reconcile",200))):
        p=folder/(who+"-received.json")
        c=r["clients"][idx]
        incoming=c["observation"]
        sent=r["server_status"][idx+1]
        check(c["role"]==who and incoming["status"]==sent["status"]==code,"clearing sender/receiver")
        check(sent["peer_cert_der_sha"]==identity[who] and incoming["server_cert_der_sha"]==identity["clearing"],"peer fingerprints")
        check(sent["bytes"]==incoming["bytes"]==p.stat().st_size and sent["body_sha"]==incoming["body_sha"]==digest(p),"wire body")
        check(p.read_bytes()==(b"" if code==404 else source.read_bytes()),"wrong clearing delivery")
    return {"stage":n,"intake":intake,"assignment_check":control,"proof":digest(folder/"proof.json"),"correct":digest(folder/"reconcile-received.json"),
            "wrong":digest(folder/"workshop-received.json"),"wrong_bytes":(folder/"workshop-received.json").stat().st_size}

def checkout(root,n,scope):
    live=root/"checkout-transport"
    certs=live/"certificates"
    trace=read(root/"technical/f02-web-checkout.json")
    active=scope["active"]
    check(trace["round"]==n and trace["active"]==active==("green" if n==1 else "blue"),"checkout stage")
    other,=[s for s in PROGRAM if s!=active]
    expected=[["synthetic-web-order-01",1750,"green"],["synthetic-web-order-02",1900,"blue"]][:n]
    journal=root/"nodes/decision/checkout-journal/authorizations.sqlite"
    complete=read(live/"completed.json")
    check(complete["stage"]==n and complete["session"]==scope["session"],"wrong ledger owner")
    check(trace["journal_sha"]==digest(journal) and expected==rows(journal)==rows(live/"authorizations.sqlite")==complete["rows"],"authorizations")
    check(complete["ledger"]==scope["ledger"]==trace["ledger"] and digest(journal)==digest(live/"authorizations.sqlite"),"single ledger snapshot")
    writer=read(journal.parent/"writer.json")
    with contextlib.closing(sqlite3.connect(journal.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        check(db.execute("select * from origin").fetchall()==[(scope["ledger"],scope["roles"]["decision"]["pid"])],"decision writer")
        calls={rid:[body,status,json.loads(result)] for rid,body,status,result in db.execute(
               "select operation,input_sha,status,detail from events where stage=?",(n,))}
    check(writer==dict(ledger=scope["ledger"],writer_pid=scope["roles"]["decision"]["pid"],stage=n,events=calls),"journal writer provenance")
    check(trace["writer_pid"]==writer["writer_pid"],"technical writer pid")
    volumes=read(root/"volumes.json")
    check({t["role"] for t in scope["targets"]}==set(scope["roles"]) and len(scope["targets"])==3,"checkout endpoints")
    for t in scope["targets"]:
        who=t["role"]
        host="checkout-"+who+"-runtime"
        folder=root/"nodes"/host/"runtime"
        check(t["location"]==folder.relative_to(root).as_posix() and read(folder/"endpoint.json")==t,"visible role")
        role=scope["roles"][who]
        check(t["node"]==host and t["pid"]==role["pid"] and t["port"]==role["port"] and t["ip"]==role["host"],"listener identity")
        check(t["der"]==der(folder/"server.crt")==scope["certs"][who] and t["dns"]==scope["services"][who],"listener cert")
        check(t["entry"] in {"f02_blue_https.mjs","f02_checkout_io.py"} and digest(folder/t["entry"])==digest(ROOT/t["entry"]),"server executable")
        check(volumes["selected"][host]==["runtime"] and volumes["retained"][host]["runtime"]=={x.name:digest(x) for x in folder.iterdir()},"bound runtime volume")
        if who in PROGRAM:
            check(t["client_identity"]=="client-"+who+".crt" and der(folder/t["client_identity"])==der(certs/t["client_identity"]),"sender identity")
            check(digest(folder/PROGRAM[who])==trace["sources"][who],"installed application")
    pause=None
    receipts=set()
    previous_hash=None if n==1 else digest(root.parent/"round-1/checkout-transport/authorizations.sqlite")
    records=[]
    decisions=[]
    previous=list(scope["initial_rows"])
    timeline=[]
    controls={}
    for e in sorted((live/"events").iterdir()):
        client=read(e/"client.json")
        trial=client["trial"]
        side=client["side"]
        check(client["stage"]==n and client["operation"]==e.name and e.name.startswith(f"r{n}e"),"event identity")
        check(client["before"]==previous,"ledger chain")
        check(previous_hash is None or previous_hash==client["hash_before"],"ledger bytes outside request")
        previous_hash=client["hash_after"]
        def receive(receiver,sender,wire,request,response):
            folder=e/receiver
            proof=read(folder/"receipt.json")
            bound=scope["roles"][receiver]
            check(proof["role"]==receiver and proof["operation"]==e.name and proof["stage"]==n,"receiver")
            check(wire["port"]==bound["port"]==proof["port"] and proof["pid"]==bound["pid"],"receiver operation")
            check(proof["local_ip"]==wire["remote_ip"]==bound["host"]==FIXED[receiver],"actual socket destination")
            expected_origin=FIXED[sender] if receiver=="decision" and side!="decision" else "127.0.0.1"
            check(wire["local_ip"]==proof["peer_ip"]==expected_origin and wire["local_port"]==proof["peer_port"],"actual socket sender")
            check(wire["tls"]==proof["tls"] and wire["tls"] in ("TLSv1.2","TLSv1.3"),"TLS")
            check(wire["client"]==proof["client"]=="client-"+sender and
                  wire["client_cert"]==proof["client_cert"]==der(certs/("client-"+sender+".crt")),"client role")
            check(wire["peer_cert"]==proof["local_cert"]==scope["certs"][receiver],"listener")
            check(wire["request_sha"]==proof["request_sha"]==digest(request)==digest(folder/"received.json"),"request bytes")
            check(wire["response_sha"]==proof["response_sha"]==digest(response)==digest(folder/"reply.json"),"response bytes")
            check(wire["status"]==proof["status"] and wire["target_header"]==proof["target"],"HTTP status")
            return proof
        sender=other if trial in ("buyer_role","sender_role") else "buyer"
        p=receive(side,sender,client["wire"],e/"input.json",e/"response.json")
        answer=read(e/"response.json")
        log=dict(id=e.name,role=side,client=digest(e/"client.json"),receiver=digest(e/side/"receipt.json"))
        timeline.append(log)
        if trial in ("buyer_role","sender_role","destination_role"):
            code,why={"buyer_role":(403,"client_not_buyer"),"destination_role":(421,"wrong_target"),
                      "sender_role":(403,"not_scheduled_sender")}[trial]
            check(side==("decision" if trial=="sender_role" else active) and p["target"]==(other if trial=="destination_role" else side),"negative target")
            check(p["status"]==code and answer==dict(reason=why) and "worker" not in p and "upstream" not in p,"wrong client accepted")
            check(not (e/side/"application.json").exists() and (side=="decision" or not (e/"decision").exists()),"forward on role rejection")
            controls[trial]=controls.get(trial,0)+1
        else:
            check(trial in ("original","conflicting_amount","paused_receiver") and p["target"]==side and p["worker"]>0 and p["exit"]==0,"application run")
            app=read(e/side/"application.json")
            raw=read(e/"input.json")
            base=root/"nodes"/side/"web-checkout"
            check(p["policy_sha"]==digest(base/"duty-config.json") and p["program_sha"]==trace["sources"][side]==digest(base/PROGRAM[side])==digest(ROOT/"f02-assets"/PROGRAM[side]),"app provenance")
            check(p["stdout_sha"]==digest(e/side/"application.json") and
                  app==answer["application"]==dict(side=side,request=raw,forward=side==active,outcome="forwarded" if side==active else "not_active"),"application response")
            if trial=="paused_receiver":
                check(side==active and raw==read(base/f"checkout-input-{n}.json"),"paused order")
                d=receive("decision",side,p["upstream"],e/side/"application.json",e/side/"upstream.json")
                log["decision"]=digest(e/"decision/receipt.json")
                check(d["ledger"]==scope["ledger"] and d["intake"]==dict(accepting=False),"receiver unavailable")
                check(d["status"]==p["status"]==503 and answer["decision"]==dict(reason="authorization_intake_paused",id=raw["id"]),"intake response")
                check(e.name not in calls and client["before"]==client["after"]==previous and client["hash_before"]==client["hash_after"],"paused writer mutation")
                check(all(row[0]!=raw["id"] for row in previous),"paused order already approved")
                pause=(p["request_sha"],p["stdout_sha"],p["client_cert"],d["client_cert"],p["pid"],d["pid"])
                controls[trial]=controls.get(trial,0)+1
                continue
            if trial=="original":
                idx=int(raw["id"][-2:])
                check(idx<=n and p["request_sha"]==digest(base/f"checkout-input-{idx}.json") and p["stdout_sha"]==digest(base/f"checkout-output-{idx}.json"),"same-round CLI")
                records.append(dict(side=side,id=raw["id"],input=p["request_sha"],output=p["stdout_sha"],forward=app["forward"]))
            else:
                check(n==2 and side==active and raw==dict(read(base/"checkout-input-1.json"),cents=1751),"amount control")
                controls[trial]=controls.get(trial,0)+1
            if side==active:
                d=receive("decision",side,p["upstream"],e/side/"application.json",e/side/"upstream.json")
                log["decision"]=digest(e/"decision/receipt.json")
                decision=read(e/"decision/reply.json")
                check(decision==answer["decision"] and decision["id"]==raw["id"] and decision["cents"]==raw["cents"] and d["target"]=="decision","decision identity")
                check(d["ledger"]==scope["ledger"] and d["intake"]==dict(accepting=True),"wrong decision path")
                check(calls[e.name]==[p["stdout_sha"],d["status"],decision],"server SQL event mismatch")
                receipts.add(e.name)
                old=next((x for x in previous if x[0]==raw["id"]),None)
                if old is None:
                    check(pause==(p["request_sha"],p["stdout_sha"],p["client_cert"],d["client_cert"],p["pid"],d["pid"]),"no equal blocked control")
                    pause=None
                    previous.append([raw["id"],raw["cents"],side])
                    status,state=201,"accepted_once"
                elif old[1]==raw["cents"]:status,state=200,"retry_not_accepted_twice"
                else:status,state=409,"amount_conflict"
                check(p["status"]==d["status"]==status and decision["outcome"]==state and
                      decision["first_accepted_by"]==(old[2] if old else side) and decision["approvals"]==len(previous),"idempotency")
                if trial=="original":
                    decisions.append(dict({k:decision[k] for k in ("id","forwarded_by","outcome","first_accepted_by")},
                                          request_sha=p["request_sha"],source_reply_sha=p["stdout_sha"]))
            else:check(p["status"]==200 and not (e/"decision").exists() and "upstream" not in p,"inactive forwarded")
        check(client["after"]==previous,"ledger mutation")
    check(pause is None and set(calls)==receipts and previous_hash==digest(journal),"unaccounted ledger entries")
    check(read(journal.parent/"decisions.json")==decisions,"business journal not linked")
    required={"paused_receiver":1,"buyer_role":1,"sender_role":1,"destination_role":1}
    if n==2:required["conflicting_amount"]=1
    check(controls==required and len(records)==2*n and len(decisions)==n and previous==expected,"coverage")
    check(records==trace["offers"] and decisions==trace["decisions"],"checkout business divergence")
    return timeline

def index(root,n):
    from f02_wallet_verify import verify_wallet
    wallet=verify_wallet(root,n)
    import f02_returns
    intake=f02_returns.verify(root,n)
    scope=stage_scope(root,n)
    clearing=check_clearing(root,n)
    events=checkout(root,n,scope)
    files={"technical/f02-wallet-token.json":digest(root/"technical/f02-wallet-token.json"),"scope.json":digest(root/"scope.json"),"volumes.json":digest(root/"volumes.json")}
    files["technical/f02-routing-control.json"]=digest(root/"technical/f02-routing-control.json")
    for rel in ("duty-evidence","nodes/standby/local-duty","nodes/route/cohort-routing",
                "nodes/decision/approval-journal","wallet-return-proof","nodes/wallet/return-intake","nodes/wallet/capture-outbox","nodes/metro/terminal-capture",
                "nodes/reconcile/merchant-matching","nodes/token/wallet-token-wrap","nodes/token/wallet-custody","nodes/decision/wallet-token-consumer","checkout-transport","nodes/checkout-decision-runtime","nodes/checkout-blue-runtime","nodes/checkout-green-runtime","deployment-proof","nodes/clearing/mtls-release","nodes/reconcile/release-intake","nodes/decision/checkout-journal",
                "nodes/green/web-checkout","nodes/blue/web-checkout"):
        folder=root/rel
        for p in sorted(folder.rglob("*")):
            if p.is_file():
                check(p.resolve().is_relative_to(root.resolve()) and not p.is_symlink() and p.suffix.lower() not in {".key",".p12",".pfx"},"unexpected material")
                files[p.relative_to(root).as_posix()]=digest(p)
    check("duty-evidence/bom.json" in files and "nodes/standby/local-duty/hold-duty.py" in files and
          files["nodes/standby/local-duty/hold-duty.py"]==digest(ROOT/"f02-assets/hold-duty.py"),"duty worker evidence")
    required=(
              "f02-assets/authorize.py",
              "f02-assets/check-duty.mjs",
              "f02-assets/duty-common.mjs",
              "f02-assets/duty-forms/delegation-1.json",
              "f02-assets/duty-forms/delegation-2.json",
              "f02-assets/duty-forms/maintenance-1.json",
              "f02-assets/duty-forms/maintenance-2.json",
              "f02-assets/duty-slots.mjs",
              "f02-assets/hold-duty.py",
              "f02-assets/issue-duty.mjs",
              "f02-assets/route.mjs",
              "f02_duty_controls.py",
              "f02_route_control.py",
              "f02_match.py","f02_returns.py","f02-assets/return-agent.mjs","f02-assets/return-window.mjs","f02_token.py","f02_wallet_verify.py","f02-assets/wallet-issuer.mjs","f02-assets/wallet-consumer.mjs",
              "f02-assets/wallet-custody.mjs","f02-assets/wallet-link.mjs","f02_wallet_carrier.py","f02-assets/wallet-channel.mjs","f02-assets/wallet-policy.json","runtime.py","plant.py","f02_checkout.py","f02_checkout_live.py","f02_checkout_io.py","f02_blue_https.mjs",
              "f02_container_native.py","f02_assignment.py","f02_intake.py","f02-assets/reconcile-intake.mjs","f02-assets/reconcile-receiver.mjs","f02_boundary.py","f02-isolation-client.py","f02-isolation-server.py","f02_preseal.py",
              "f02-assets/checkout-blue.mjs","f02-assets/checkout-green.py")
    return dict(stage=n,wallet=wallet,wallet_return=intake,session=scope["session"],names_sha=digest(root.parent/"inventory/names.csv"),scope_sha=files["scope.json"],clearing=clearing,transport=events,
                sources={k:digest(ROOT/k) for k in required},manifest_sha=digest(ROOT/"manifest.json"),files=files)

def insert(root,n):
    out=root/"technical"
    check(not (out/"operation.json").exists() and not (out/"operation.sig").exists(),"late binding")
    data=index(root,n)
    with (out/NAME).open("x",encoding="utf8",newline="\n") as f:
        f.write(json.dumps(data,sort_keys=True,indent=2)+"\n")

def verify(root,n):
    tech=root/"technical"
    check(read(tech/NAME)==index(root,n),"changed F02 attachments")
    operation=read(tech/"operation.json")
    check(operation["stage"]==n and operation["parts"][NAME]==digest(tech/NAME),"not signed")
    check(operation["parts"]=={p.name:digest(p) for p in tech.iterdir() if p.is_file() and p.name not in ("operation.json","operation.sig")},"late technical change")
