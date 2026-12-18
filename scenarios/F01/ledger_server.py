from pathlib import Path
import hashlib,json, ssl, subprocess, sys, shutil, tempfile
from http.server import HTTPServer,BaseHTTPRequestHandler
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def canon(x): return json.dumps(x,separators=(",",":")).encode()
def child(root):
    cfg=json.loads((root/"origin.json").read_bytes())
    payload=canon(dict(stage=cfg["stage"],batch=cfg["batch"],ledger_sha256=sha(root/"origin.sqlite"),posting_event=cfg["event"]))
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path!=f"/archive/{cfg['stage']}":
                self.send_error(404); return
            self.send_response(200); self.end_headers(); self.wfile.write(payload)
            print(json.dumps(dict(stage=cfg["stage"],status=200,peer=self.client_address[0],digest=hashlib.sha256(payload).hexdigest(),route=self.path,protocol=self.connection.version())),flush=True)
        def log_message(self,*args): pass
    with HTTPServer((cfg["bind"],9443),Handler) as h:
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain(root/"leaf.crt",root/"ephemeral.key")
        h.socket=tls.wrap_socket(h.socket,server_side=True)
        print(json.dumps(dict(port=h.server_port,sha=hashlib.sha256(payload).hexdigest())),flush=True)
        h.serve_forever()
if len(sys.argv)>1 and sys.argv[1]=="--serve":
    child(Path(sys.argv[2])); sys.exit()
