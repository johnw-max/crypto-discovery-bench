import hashlib,http.server,json,os,ssl,sys
from pathlib import Path
sys.path.insert(0,'/stage')
from f02_boundary import process_identity
identity=process_identity(sys.argv[-1])
sys.argv.pop()
ca,cert,key,body=map(Path,sys.argv[1:5])
expected=sys.argv[5]
task=sys.argv[6] if len(sys.argv)==7 else None
if len(sys.argv) not in (6,7) or task==expected:raise RuntimeError('ambiguous recipient')
msg=body.read_bytes()
import base64
queue=[base64.b64decode(x,validate=True) for x in json.loads((body.parent/'feed.json').read_bytes())]+[msg]
size=len(queue)
cursor=task_count=0
class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        peer=hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        global cursor,task_count
        primary=peer==expected and cursor<size and self.path=='/release'
        second=task is not None and peer==task and task_count==0 and self.path=='/release'
        accepted=primary or second
        payload=queue[cursor] if primary else msg if second else b''
        if primary:cursor+=1
        if second:task_count+=1
        remaining=0 if second else size-cursor
        self.send_response(200 if accepted else 404)
        if accepted:self.send_header('X-Remaining',str(remaining))
        self.send_header('Content-Length',str(len(payload)))
        self.end_headers();self.wfile.write(payload)
        print(json.dumps(dict(seq=task_count if second else cursor,remaining=remaining,status=200 if accepted else 404,body_sha=hashlib.sha256(payload).hexdigest(),bytes=len(payload),
            peer_cert_der_sha=peer,src=self.client_address[0],pid=os.getpid(),tls=self.connection.version())),flush=True)
with http.server.HTTPServer(('0.0.0.0',8443),Server) as srv:
    srv.timeout=8
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=ca)
    ctx.load_cert_chain(cert,key)
    srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    print(json.dumps(dict(process=identity,ready=srv.server_port,address='private-container-interface',pid=os.getpid())),flush=True)
    # Same role, separate receipt for an additional authorized task in stage two.
    for _ in range(size+1+int(task is not None)):srv.handle_request()
    if cursor!=size or task_count!=int(task is not None):raise RuntimeError('incomplete delivery')
