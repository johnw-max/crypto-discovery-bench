"""Lab host. All interfaces are assigned by the local supervisor. No URL or path supplied by the network."""
import sys,os,subprocess as sp,socket,ssl,json,threading,hashlib,ipaddress,http.client
from pathlib import Path
from http.server import HTTPServer,BaseHTTPRequestHandler
import tempfile,contextlib
HOME=Path.cwd()
sys.path.insert(0,str(Path(__file__).resolve().parent))
import sites
def check(cond,msg):
 if not cond:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def store(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n','utf8')
def cli(tool,*a,stdin=None):
 return sp.run([tool,*a],input=stdin,stdout=sp.PIPE,stderr=sp.PIPE,timeout=20,check=True).stdout
def getline(p):
 x=json.loads(sys.stdin.buffer.readline());return x
def say(data):print(json.dumps(data),flush=True)
def local(ip):
 a=ipaddress.ip_address(ip)
 check(a.version==4 and a.is_loopback and str(a)==ip,'local only')
 return ip
def request(peer,url,sslfile,trace=None):
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
 ctx.load_verify_locations(cafile=str(sslfile))
 with socket.create_connection((local(peer['ip']),peer['port']),timeout=5) as s:
  with ctx.wrap_socket(s,server_hostname=peer['dns']) as c:
   fingerprint=sha(c.getpeercert(True))
   check(fingerprint==peer['der'],'wrong leaf')
   ver=c.version();cipher=c.cipher()[0]
   if trace is not None:check(len(trace)==32 and all(c in "0123456789abcdef" for c in trace),"invalid receipt ID")
   header="X-Request-ID: "+trace+"\r\n" if trace else ""
   c.sendall(('GET '+url+' HTTP/1.0\r\nHost: '+peer['dns']+'\r\n'+header+'\r\n').encode('ascii'))
   with http.client.HTTPResponse(c) as res:
    res.begin()
    raw=res.read(2000000)
    receipt=dict(der=fingerprint,status=res.status,tls=ver,cipher=cipher,bytes=len(raw),sha256=sha(raw))
    if trace:
     check(res.getheader("X-Request-ID")==trace,"missing response ID")
     receipt.update(trace=trace)
    return raw,receipt
class Port(HTTPServer):
 allow_reuse_address=False
 def __init__(self,ip,handler):
  super().__init__((ip,0),handler,bind_and_activate=False)
  if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
  from socketserver import TCPServer
  TCPServer.server_bind(self)
  self.server_name,self.server_port=self.server_address
  self.forward=None;self.transit=[];self.ctx=None;self.thread=None;self.before_http=0;self.handshakes=0;self.changes=0;self.sent=[];self.unit=None
 def activate(self,msg):
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  ctx.minimum_version=ssl.TLSVersion(msg['min'])
  ctx.maximum_version=ssl.TLSVersion(msg['max'])
  if msg.get('curve'):ctx.set_ecdh_curve(msg['curve'])
  ctx.set_alpn_protocols(['http/1.1'])
  with tempfile.TemporaryDirectory(dir=HOME) as tmp:
   c=Path(tmp)/'cert';k=Path(tmp)/'key'
   c.write_text(msg['crt'],'ascii');k.write_text(msg['key'],'ascii')
   ctx.load_cert_chain(c,k)
  self.ctx=ctx;self.changes+=1
  if self.thread is None:
   self.server_activate()
   self.thread=threading.Thread(target=self.serve_forever,args=(0.04,),daemon=True)
   self.thread.start()
 def get_request(self):
  raw,addr=super().get_request()
  try:
   raw.settimeout(3)
   if not ipaddress.ip_address(addr[0]).is_loopback:raise ConnectionError()
   c=self.ctx.wrap_socket(raw,server_side=True)
   self.handshakes+=1
   return c,addr
  except OSError:raw.close();raise
 def close(self):
  if self.thread:
   self.shutdown();self.thread.join(3)
   check(not self.thread.is_alive(),'listener still active')
  self.server_close()
  check(self.socket.fileno()==-1,'socket release')
class GET(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def handle_one_request(self):
  try:super().handle_one_request()
  except (ConnectionResetError,BrokenPipeError,ConnectionAbortedError):
   if getattr(self,'command',None):raise
   self.server.before_http+=1;self.close_connection=True
 def do_GET(self):
  if hasattr(self.connection,'policy'):return sites.serve(self,HOME,request)
  unit=self.server.unit
  code=200
  if self.path=='/status':
   body=json.dumps({'role':self.server.role,'fixture':True}).encode()
  elif self.server.forward and getattr(self.server,'enabled',False) and self.path in ('/delivery/1','/delivery/2'):
   body,meta=request(self.server.forward,self.path,HOME/'forward.pem')
   code=meta['status'];self.server.transit.append(dict(step=int(self.path[-1]),**meta))
  elif unit and self.path=='/delivery/'+str(unit[0]):
   body=unit[1]
   self.server.sent.append([unit[0],sha(body)])
  else:code=404;body=b'{}'
  self.send_response(code);self.send_header('Content-Type','application/json')
  self.send_header('Content-Length',str(len(body)));self.end_headers()
  self.wfile.write(body)
def main():
 cfg=getline(None)
 ip=local(cfg['ip']);tool=cfg['ssl']
 ports={};phase=0
 say({'pid':os.getpid(),'ip':ip,'node':cfg['name']})
 try:
  for line in sys.stdin:
   d=json.loads(line);op=d['command'];k=d.get('alias')
   if op=='stop':break
   if op=='reserve':
    check(k not in ports,'duplicate bind')
    srv=ports[k]=Port(ip,GET);srv.role=k
    say({'ip':srv.socket.getsockname()[0],'port':srv.server_port})
   elif op=='activate':
    ports[k].activate(d);say({'activated':ports[k].changes})
   elif op=='sites':
    sites.apply(ports[k],d['mapping'],HOME)
    say(dict(ready=True))
   elif op=='traffic':
    say(ports[k].journal)
   elif op=='close':
    srv=ports.pop(k);srv.close();say({'closed':True,'handshakes':srv.handshakes,'sent':srv.sent})
   elif op=='route':
    if d['link']:
     local(d['link']['ip'])
     check(d['link']['dns'].endswith('.test') and k=='handoff','local handoff')
     (HOME/'forward.pem').write_text(d['anchor'],'ascii')
    ports[k].forward=d['link'];say(dict(configured=bool(d['link'])))
   elif op=='reload':
    f=HOME/'edge/nginx/conf.d/route.conf'
    raw=f.read_bytes();text=raw.decode('ascii')
    choices=[row.strip() for row in text.splitlines() if row.strip().startswith(('proxy_pass ','return '))]
    check(len(choices)==1 and k=='handoff','single policy required')
    # This exact, local switch never resolves arbitrary addresses from config.
    active=choices[0].startswith('proxy_pass https://')
    check(active or choices[0]=='return 404;','unrecognized policy')
    ports[k].enabled=active
    say(dict(via=active,sha=sha(raw),pid=os.getpid()))
   elif op=='ledger':say(ports[k].transit)
   elif op=='index':
    check(d['step']==phase and phase in (1,2),'phase')
    utility=(HOME/'bin'/d['binary']).resolve()
    check(utility.parent==HOME/'bin' and utility.suffix=='.exe','only local build')
    raw=(HOME/'verified').read_bytes()
    import time
    invocations=[]
    def measured(path,content):
     check(path.parent==HOME/'bin' and path.name in d['expected'] and not path.is_symlink(),'local executable')
     fp=sha(path.read_bytes());check(fp==d['expected'][path.name],'binary fingerprint')
     start=time.time_ns()
     with sp.Popen([str(path)],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE) as child:
      try:result,err=child.communicate(content,timeout=18)
      except sp.TimeoutExpired:
       child.kill();child.communicate();raise
      finish=time.time_ns()
      check(child.returncode==0 and not err and sha(path.read_bytes())==fp,'native operation')
      invocations.append(dict(name=path.name,image=fp,pid=child.pid,parent=os.getpid(),start=start,end=finish,input_sha256=sha(content),output_sha256=sha(result),exit=child.returncode))
     return result
    result=measured(utility,raw);check(isinstance(json.loads(result),dict),'index')
    (HOME/'index.json').write_bytes(result)
    cli(tool,'dgst','-sha256','-sign','receipt.key','-out','receipt.sig','index.json')
    attest=cli(cfg['nodejs'],d['program'],stdin=result)
    (HOME/'attestation.json').write_bytes(attest)
    digest=None
    if d['journal']:
     value=measured(HOME/'bin/journal.exe',result)
     (HOME/'journal.out').write_bytes(value)
     digest=value.decode('ascii').strip()
    say(dict(invocations=invocations,host=cfg['name'],worker=os.getpid(),native_sha256=sha(utility.read_bytes()),input=sha(raw),index=sha(result),native_digest=digest))
   elif op=='stats':
    say({a:dict(handshakes=s.handshakes,pre_http_closes=s.before_http,changes=s.changes,sent=s.sent,port=s.server_port,active=bool(s.thread)) for a,s in ports.items()})
   elif op=='signer':
    cli(tool,'genpkey','-algorithm','ED25519','-out','identity.key')
    pub=cli(tool,'pkey','-in','identity.key','-pubout')
    say({'public':pub.decode('ascii')})
   elif op=='publish':
    check(d['stage']==phase+1,'publisher sequence');phase+=1
    mod=Path(d['entry'])
    msg=cli(cfg['nodejs'],str(mod.parent/'dispatch.mjs'),stdin=json.dumps(d['input'],ensure_ascii=False).encode())
    check(type(json.loads(msg))==dict and len(msg)<900000,'invalid journal')
    bundle=json.loads(msg)
    check(bundle['stage']==phase and bundle['name']==cfg['name'],'envelope')
    signed=HOME/'outbox.json'
    signed.write_bytes(msg)
    if k:ports[k].unit=(phase,msg)
    say(dict(payload=sha(msg),entry=sha(mod.read_bytes()),bytes=len(msg)))
   elif op=='receive':
    check(d['stage']==phase+1,'receiver sequence');phase+=1
    if d['peer']:
     body,delivery=request(d['peer'],'/delivery/'+str(phase),HOME/'authority.pem')
     check(delivery['status']==200,'phase not ready')
    else:
     body=(HOME/'mailbox.json').read_bytes()
     delivery=dict(sha256=sha(body),bytes=len(body),transport='file')
    check(sha(body)==d['hash'],'incomplete envelope')
    (HOME/'inbox.json').write_bytes(body)
    envelope=json.loads(body)
    check(envelope['stage']==phase and envelope['name']==d['sender'],'stale or other office')
    import base64
    msg=base64.b64decode(envelope['message'],validate=True)
    (HOME/'verified').write_bytes(msg)
    (HOME/'signature').write_bytes(base64.b64decode(envelope['signature'],validate=True))
    cli(tool,'pkeyutl','-verify','-pubin','-inkey','sender.pem','-in','verified','-sigfile','signature','-rawin')
    # Route only the authenticated bytes. A content match alone is not a valid signature.
    packet=json.loads(msg)
    check(packet['stage']==phase and packet['name']==d['sender'],'incorrect signed journal')
    mod=Path(d['entry'])
    r=cli(sys.executable,'-I','-B','-X','utf8',str(mod.parent/'consume.py'),stdin=json.dumps([packet['document'],d['context']],ensure_ascii=False).encode())
    out=json.loads(r)
    check(type(out)==dict and out,'empty response')
    say(dict(delivery=delivery,signature_verified=True,entry=sha(mod.read_bytes()),response=out))
   else:raise ValueError('command')
 finally:
  for srv in ports.values():srv.close()
if __name__=='__main__':main()
