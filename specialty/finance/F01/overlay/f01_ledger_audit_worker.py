import argparse,hashlib,http.client,ipaddress,json,socket,ssl,sqlite3,sys
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('--check-control',action='store_true')
args=p.parse_args()
cfg=json.loads(Path("audit-peer.json").read_bytes())
peer=cfg["peer"]
assert ipaddress.ip_address(peer["ip"]).is_loopback and ipaddress.ip_address(cfg["receiver_ip"]).is_loopback
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(cafile="ledger-peer-root.crt")
with socket.create_connection((peer["ip"],peer["port"]),5,source_address=(cfg["receiver_ip"],0)) as s:
    with ctx.wrap_socket(s,server_hostname=peer["dns"]) as tls:
        cert=hashlib.sha256(tls.getpeercert(True)).hexdigest()
        assert cert==peer["der"]
        tls.sendall(("GET /archive/"+str(cfg["stage"])+" HTTP/1.0\r\nHost: "+peer["dns"]+"\r\n\r\n").encode("ascii"))
        with http.client.HTTPResponse(tls) as reply:
            reply.begin()
            assert reply.status==200
            wire=reply.read(10000)
env=json.loads(wire)
assert env["stage"]==cfg["stage"] and env["batch"]==cfg["batch"]
ledger=Path("received.sqlite").resolve()
digest=hashlib.sha256(ledger.read_bytes()).hexdigest()
control=dict(env)
if args.check_control:control["ledger_sha256"]="0"*64
if control["ledger_sha256"]!=digest:
    print(json.dumps(dict(verified=False,reason="refused-mismatched-database-digest")))
    raise SystemExit(0)
with sqlite3.connect(ledger.as_uri()+"?mode=ro&immutable=1",uri=True) as db:
    rows=db.execute("SELECT event,cents FROM postings ORDER BY event").fetchall()
assert rows==[("F01-A-booking-1",1250)] and env["posting_event"]==rows[0][0]
result=dict(verified=True,reason="independent-readonly-audit",stage=cfg["stage"],batch=cfg["batch"],ledger_sha256=digest,
    source_cert_sha256=cert,response_sha256=hashlib.sha256(wire).hexdigest(),posting_event=rows[0][0],one_booking_cents=rows[0][1])
Path("audit-result.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf8",newline="\n")
print(json.dumps(result))

