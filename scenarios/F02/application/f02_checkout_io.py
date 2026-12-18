"""Local wire primitives and Python roles. No remote address parameter."""
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.client import HTTPResponse
import hashlib, json, os, socket, sqlite3, ssl, subprocess, sys, threading, time

HOSTS={"decision":"127.0.2.241","blue":"127.0.2.242","green":"127.0.2.243"}
def published_names():
    return [("decision.test" if role=="decision" else "checkout.test",ip) for role,ip in HOSTS.items()]

def sha(data):
    return hashlib.sha256(data).hexdigest()

def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()

def write(path, data):
    with Path(path).open("xb") as stream:
        stream.write(data if isinstance(data, bytes) else encode(data))

def read(path):
    return json.loads(Path(path).read_bytes())

def cert_digest(path):
    return sha(ssl.PEM_cert_to_DER_cert(Path(path).read_text("ascii")))

def send(home, client, target, port, data, request_id, destination, *, from_green=False):
    name = "decision.test" if target == "decision" else "checkout.test"
    route = "/authorize" if target == "decision" else "/checkout"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=home/"issuer.crt")
    context.load_cert_chain(home/(client+".crt"), home/(client+".key"))
    origin=HOSTS["green"] if from_green else "127.0.0.1"
    with socket.create_connection((HOSTS[target], port), timeout=12, source_address=(origin,0)) as raw:
        with context.wrap_socket(raw, server_hostname=name) as chan:
            peer = sha(chan.getpeercert(True))
            local_ip,local_port=chan.getsockname()
            remote_ip,remote_port=chan.getpeername()
            if (remote_ip,remote_port)!=(HOSTS[target],port) or local_ip!=origin: raise ValueError("unexpected checkout socket")
            sent = (f"POST {route} HTTP/1.1\r\nHost: {name}\r\nContent-Type: application/json\r\n"
                    f"X-Operation: {request_id}\r\nX-Target: {destination}\r\n"
                    f"Connection: close\r\nContent-Length: {len(data)}\r\n\r\n").encode("ascii")
            chan.sendall(sent + data)
            with HTTPResponse(chan) as response:
                response.begin()
                reply = response.read()
                evidence = dict(local_ip=local_ip,local_port=local_port,remote_ip=remote_ip,client=client, client_cert=cert_digest(home/(client+".crt")),
                                peer_cert=peer, tls=chan.version(), name=name, port=port,
                                target_header=destination, status=response.status,
                                request_sha=sha(data), response_sha=sha(reply))
    return reply, evidence

def serve():
    config = read("local.json")
    role = config["role"]
    if role not in ("green", "decision"):
        raise ValueError("unknown role")
    events = Path(config["events"])
    clients = {cert_digest(p): p.stem for p in Path(".").glob("client-*.crt")}
    profiles = {}
    def profile(stage):
        if stage in profiles: return profiles[stage]
        base = Path(str(stage))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(base/"server.crt", base/"server.key")
        ctx.load_verify_locations(cafile="issuer.crt")
        ctx.verify_mode = ssl.CERT_REQUIRED
        profiles[stage] = ctx
        return ctx
    if role == "decision":
        with sqlite3.connect("authorizations.sqlite") as db:
            db.execute("CREATE TABLE approvals(id TEXT PRIMARY KEY,cents INTEGER NOT NULL,accepted_side TEXT NOT NULL)")
            db.execute("CREATE TABLE origin(name TEXT PRIMARY KEY, writer_pid INTEGER)")
            db.execute("INSERT INTO origin VALUES (?,?)",(config["ledger"],os.getpid()))
            db.execute("CREATE TABLE events(operation TEXT PRIMARY KEY, stage INTEGER NOT NULL, input_sha TEXT NOT NULL, status INTEGER NOT NULL, detail TEXT NOT NULL)")
        db.close()

    class Listener(HTTPServer):
        allow_reuse_address = False
        def server_bind(self):
            from socketserver import TCPServer
            TCPServer.server_bind(self)
            self.server_name,self.server_port=self.server_address
        def get_request(self):
            raw, address = self.socket.accept()
            raw.settimeout(12)
            stage = int(Path("stage").read_text("ascii"))
            try:
                chan = profile(stage).wrap_socket(raw, server_side=True)
                chan.stage = stage
                return chan, address
            except BaseException:
                raw.close()
                raise

    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            rid = self.headers["X-Operation"]
            stage = self.connection.stage
            if not (0 < size <= 4096 and rid.isascii() and rid.isalnum() and len(rid) < 40):
                self.send_error(400)
                return
            base = Path(str(stage))
            raw = self.rfile.read(size)
            client_cert = sha(self.connection.getpeercert(True))
            client = clients.get(client_cert)
            dest = self.headers["X-Target"]
            out = events/rid/role
            out.mkdir()
            write(out/"received.json", raw)
            server_ip,server_port=self.connection.getsockname()
            peer_ip,peer_port=self.connection.getpeername()
            if (server_ip,server_port)!=(HOSTS[role],self.server.server_port):raise ValueError("incorrect listener")
            log = dict(local_ip=server_ip,peer_ip=peer_ip,peer_port=peer_port,role=role, pid=os.getpid(), stage=stage, client=client, client_cert=client_cert,
                       local_cert=cert_digest(base/"server.crt"), request_sha=sha(raw),
                       port=self.server.server_port, tls=self.connection.version(),
                       target=dest, operation=rid, at_ns=time.time_ns())
            def respond(code, result):
                body = encode(result)
                write(out/"reply.json", body)
                write(out/"receipt.json", dict(log, status=code, response_sha=sha(body)))
                self.send_response(code)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            if dest != role:
                return respond(421, dict(reason="wrong_target"))
            if role == "green":
                if self.path != "/checkout" or client != "client-buyer":
                    return respond(403, dict(reason="client_not_buyer"))
                program = Path("checkout-green.py")
                policy = base/"duty-config.json"
                cmd = [sys.executable, "-I", "-B", "-X", "utf8", str(program), str(out/"received.json"), str(policy)]
                with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL) as worker:
                    stdout, errors = worker.communicate(timeout=8)
                    log.update(worker=worker.pid, exit=worker.returncode, policy_sha=sha(policy.read_bytes()),
                               program_sha=sha(program.read_bytes()), stdout_sha=sha(stdout))
                if worker.returncode:
                    return respond(400, dict(reason="invalid_order"))
                write(out/"application.json", stdout)
                app = json.loads(stdout)
                if not app["forward"]:
                    return respond(200, dict(application=app))
                answer, wire = send(Path("."),"client-green","decision",config["decision_port"],stdout,rid,"decision",from_green=True)
                write(out/"upstream.json",answer)
                log.update(upstream=wire)
                return respond(wire["status"], dict(application=app,decision=json.loads(answer)))
            # Distinct TLS authorization service. Reproduce f02_checkout.stage's
            # ID/amount semantics, with an explicit conflict result on this transport.
            active = read(base/"route.json")["active"]
            if self.path != "/authorize" or client != "client-"+active:
                return respond(403, dict(reason="not_scheduled_sender"))
            app = json.loads(raw)
            if app["side"] != active or app["forward"] is not True or app["outcome"] != "forwarded":
                return respond(403, dict(reason="wrong_sender_or_intent"))
            order = app["request"]
            availability=read(base/"intake.json")
            log.update(ledger=config["ledger"],intake=availability)
            if not availability["accepting"]:
                return respond(503,dict(reason="authorization_intake_paused",id=order["id"]))
            with sqlite3.connect("authorizations.sqlite") as db:
                old = db.execute("SELECT cents,accepted_side FROM approvals WHERE id=?",(order["id"],)).fetchone()
                if old and old[0] != order["cents"]:
                    code, state = 409, "amount_conflict"
                elif old:
                    code, state = 200, "retry_not_accepted_twice"
                else:
                    db.execute("INSERT INTO approvals VALUES (?,?,?)",(order["id"], order["cents"], active))
                    code, state = 201, "accepted_once"
                count = db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0]
                result=dict(id=order["id"], cents=order["cents"], forwarded_by=active,
                            first_accepted_by=old[1] if old else active, outcome=state, approvals=count)
                db.execute("INSERT INTO events VALUES (?,?,?,?,?)",
                           (rid,stage,sha(raw),code,json.dumps(result,sort_keys=True)))
            db.close()
            respond(code,result)
    with Listener((HOSTS[role],0),Handler) as server:
        thread = threading.Thread(target=server.serve_forever,args=(0.05,),daemon=True)
        thread.start()
        print(json.dumps(dict(pid=os.getpid(), role=role, port=server.server_port, host=server.server_address[0])),flush=True)
        try:
            sys.stdin.readline()
        finally:
            server.shutdown()
            thread.join(timeout=3)

if __name__ == "__main__":
    serve()

import contextlib, shutil
ROLES=("decision","blue","green")
CLIENTS=("client-buyer","client-blue","client-green")
CLEAN = {k:v for k,v in os.environ.items() if k.upper() in ("SYSTEMROOT","WINDIR","PATHEXT","COMSPEC")}
def require(cond, msg):
    if not cond: raise ValueError(msg)

def issue(home, public, openssl):
    home.mkdir()
    public.mkdir()
    cfg=home/"openssl.cnf"
    cfg.write_text("[req]\ndistinguished_name=dn\n[dn]\n","ascii")
    def ssl(*args):
        subprocess.run([str(openssl),*args],cwd=home,env={**CLEAN,"OPENSSL_CONF":str(cfg)},
                       check=True,capture_output=True,timeout=12)
    ssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
        "-keyout","issuer.key","-out","issuer.crt","-days","2","-subj","/CN=Temporary F02 test issuer",
        "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
    for idx,who in enumerate((*ROLES,*CLIENTS),1):
        client=who in CLIENTS
        name=who if client else ("decision.test" if who=="decision" else "checkout.test")
        algo=["rsa:2048"] if who=="blue" else ["ec","-pkeyopt","ec_paramgen_curve:prime256v1"]
        ssl("req","-new","-newkey",*algo,"-nodes","-keyout",who+".key","-subj","/CN="+name,"-out","req.csr")
        usage="clientAuth" if client else "serverAuth"
        (home/"leaf.ext").write_text(f"basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:{name}\nextendedKeyUsage={usage}\n","ascii")
        ssl("x509","-req","-in","req.csr","-CA","issuer.crt","-CAkey","issuer.key","-set_serial",str(idx),
            "-days","1","-sha256","-extfile","leaf.ext","-out",who+".crt")
        ssl("verify","-purpose","sslclient" if client else "sslserver","-CAfile","issuer.crt",who+".crt")
    for src in home.glob("*.crt"):shutil.copyfile(src,public/src.name)

def database_copy(db,dest):
    # Only at the synchronous response boundary, with no other writer.
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True)) as con:
        require(con.execute("PRAGMA integrity_check").fetchone()==("ok",),"database integrity")
        rows=con.execute("SELECT * FROM approvals ORDER BY id").fetchall()
        if dest is not None:shutil.copyfile(db,dest)
    return rows

def activate(stage, dirs):
    for directory in dirs.values():
        (directory/"stage").write_text(str(stage),encoding="ascii")

