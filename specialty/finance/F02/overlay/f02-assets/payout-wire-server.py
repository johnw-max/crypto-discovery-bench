import hashlib,hmac,http.server,json,os,ssl,sys
from pathlib import Path
src,cert,key=map(Path,sys.argv[1:])
data=src.read_bytes()
token=os.environ['F02_RELEASE_WIRE_TOKEN']
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        supplied=self.headers.get('Authorization','')
        ok=self.path=='/release' and hmac.compare_digest(supplied,'Bearer '+token)
        body=data if ok else b''
        self.send_response(200 if ok else 404)
        self.send_header('Content-Length',str(len(body)));self.end_headers()
        self.wfile.write(body)
        print(json.dumps(dict(event='response',status=200 if ok else 404,bytes=len(body),
                             body_sha=hashlib.sha256(body).hexdigest(),peer=self.client_address[0],pid=os.getpid())),flush=True)

with http.server.HTTPServer(('127.0.0.1',0),Handler) as srv:
    srv.timeout=8
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert,key)
    srv.socket=context.wrap_socket(srv.socket,server_side=True)
    print(json.dumps(dict(event='ready',address='127.0.0.1',port=srv.server_port,pid=os.getpid())),flush=True)
    # Two explicit observations: no credential (blank 404), then fixture receiver.
    srv.handle_request();srv.handle_request()
