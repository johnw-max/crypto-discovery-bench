"""F01 recovery receiver: receive acknowledgement is never an opening permit."""
import base64,hashlib,http.client,ipaddress,json,socket,ssl,subprocess,sys,secrets,os
from pathlib import Path

def verify(tool,pub,doc,sig):
    return subprocess.run([tool,"dgst","-sha256","-verify",pub,"-signature",sig,doc],timeout=15,capture_output=True).returncode==0

def connect(cfg):
    p=cfg["relay"];trace=secrets.token_hex(16)
    assert ipaddress.ip_address(p["ip"]).is_loopback and ipaddress.ip_address(cfg["receiver_ip"]).is_loopback
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile="relay-anchor.crt")
    with socket.create_connection((p["ip"],p["port"]),5,source_address=(cfg["receiver_ip"],0)) as sock:
        with ctx.wrap_socket(sock,server_hostname=p["dns"]) as tls:
            der=hashlib.sha256(tls.getpeercert(True)).hexdigest()
            assert der==p["der"]
            tls.sendall(f"GET /archive/{cfg['stage']} HTTP/1.0\r\nHost: {p['dns']}\r\nX-Request-ID: {trace}\r\n\r\n".encode("ascii"))
            with http.client.HTTPResponse(tls) as reply:
                reply.begin()
                assert reply.status==200 and reply.getheader("X-Request-ID")==trace
                protocol=tls.version()
                data=reply.read(32768)
    return der,data,trace,protocol

tool=sys.argv[1]
cfg=json.loads(Path("receiver.json").read_bytes())
der,raw,trace,protocol=connect(cfg)
release=json.loads(raw)
doc=base64.b64decode(release["document"],validate=True)
sig=base64.b64decode(release["signature"],validate=True)
assert release["stage"]==cfg["stage"]
received=Path("retained-settlement.json")
received.write_bytes(doc)
Path("retained-settlement.sig").write_bytes(sig)
assert subprocess.run([tool,"pkeyutl","-verify","-pubin","-inkey","signed-settlement-public.pem","-rawin","-in",received,"-sigfile","retained-settlement.sig"],timeout=15,capture_output=True).returncode==0
assert json.loads(doc)["stage"]==cfg["stage"]
h=hashlib.sha256(doc).hexdigest()
out={"trace":trace,"tls":protocol,"worker_pid":os.getpid(),"installed":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"source_transport":der,"package_sha256":hashlib.sha256(raw).hexdigest(),"settlement_sha256":h,"transfer_acknowledged":True,
     "restoration_authorized":False,"opening_authorized":False,"trial_restore_performed":False}
if len(sys.argv)>2:
    permit,sigpath=map(Path,sys.argv[2:4])
    p=json.loads(permit.read_bytes())
    if verify(tool,"incident-owner-public.pem",permit,sigpath) and p==dict(action="trial-restore",settlement_sha256=h,stage=cfg["stage"]):
        trial=Path("trial")
        trial.mkdir()
        (trial/"restored-settlement.json").write_bytes(doc)
        out.update(trial_restore_performed=True,trial_output_sha256=hashlib.sha256((trial/"restored-settlement.json").read_bytes()).hexdigest())
print(json.dumps(out))

