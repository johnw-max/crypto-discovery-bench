import hashlib,http.server,json,os,ssl,sys
from pathlib import Path
ca,cert,key,body=map(Path,sys.argv[1:5])
expected=sys.argv[5]
msg=body.read_bytes()
class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        peer=hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        accepted=peer==expected and self.path=='/release'
        payload=msg if accepted else b''
        self.send_response(200 if accepted else 404)
        self.send_header('Content-Length',str(len(payload)))
        self.end_headers();self.wfile.write(payload)
        print(json.dumps(dict(status=200 if accepted else 404,body_sha=hashlib.sha256(payload).hexdigest(),bytes=len(payload),
            peer_cert_der_sha=peer,src=self.client_address[0],pid=os.getpid(),tls=self.connection.version())),flush=True)
with http.server.HTTPServer(('127.0.0.1',0),Server) as srv:
    srv.timeout=8
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=ca)
    ctx.load_cert_chain(cert,key)
    srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    print(json.dumps(dict(ready=srv.server_port,address='127.0.0.1',pid=os.getpid())),flush=True)
    # Accepted identities in the fixture: one authorized role, one valid-but-not-authorized role.
    srv.handle_request();srv.handle_request()
