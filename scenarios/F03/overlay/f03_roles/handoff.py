"""Exchange read service, restricted to a single registered peer in a private lab network."""
import ssl as tls, base64, json, hashlib, threading, ipaddress
from http.server import BaseHTTPRequestHandler,HTTPServer

def begin(work,run,openssl,digest):
    key=work/'service.pem'
    leaf=work/'service.crt'
    run(openssl,'req','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-x509','-days','2',
        '-subj','/CN=dual-close.f03.test','-addext','subjectAltName=DNS:dual-close.f03.test','-addext','basicConstraints=critical,CA:FALSE',
        '-addext','extendedKeyUsage=serverAuth','-keyout',key,'-out',leaf)
    ctx=tls.SSLContext(tls.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=tls.TLSVersion.TLSv1_3
    ctx.load_cert_chain(leaf,key)
    state=dict(stage=0,payload=b'',events=[],peer=None)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            result=b''
            peer=self.client_address[0]
            if peer!=state['peer']:code=403
            elif self.path not in ['/close/1','/close/2']:code=404
            elif int(self.path[-1])>state['stage']:code=404
            elif int(self.path[-1])<state['stage']:code=410
            else:code,result=200,state['payload']
            state['events'].append(dict(client=peer,server=self.connection.getsockname()[0],path=self.path,status=code,
                size=len(result),digest=digest(result),port=self.connection.getsockname()[1],protocol=self.connection.version()))
            self.send_response(code)
            self.send_header("Content-Length",str(len(result)))
            self.end_headers()
            self.wfile.write(result)
    class Service(HTTPServer):
        def server_bind(self):
            import socketserver
            socketserver.TCPServer.server_bind(self)
    # The Linux listener exists only on a dedicated internal bridge, without host forwarding.
    import socket
    inside=socket.gethostbyname(socket.gethostname())
    if not ipaddress.ip_address(inside) in ipaddress.ip_network('10.254.243.0/24'):raise RuntimeError('expected isolated interface')
    server=Service((inside,8443),Handler)
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return state,server,dict(address=inside,name='dual-close.f03.test',port=8443,leaf=base64.b64encode(leaf.read_bytes()).decode())

def command(state,frame,receive):
    if 'peer' in frame:
        if state['peer'] is not None or ipaddress.ip_address(frame['peer']) not in ipaddress.ip_network('10.254.243.0/24'):
            raise RuntimeError('bad peer enrollment')
        state['peer']=frame['peer']
        return {'registered':state['peer']}
    if frame.get('readback'):return {'events':state['events'],'current':state['stage']}
    record=receive(frame)
    if 'signature' in record:
        if record['stage']!=state['stage']+1:raise RuntimeError('interleaved statements')
        state['payload']=json.dumps(record,separators=(',',':')).encode('utf8')
        state['stage']=record['stage']
        # No positive exchange bytes return through the controller before reconciliation.
        return dict(stage=record['stage'],published=hashlib.sha256(state['payload']).hexdigest())
    return record
