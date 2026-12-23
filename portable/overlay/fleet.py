"""Supervise one local operating-system process per simulated node."""
from pathlib import Path
import os,sys,ssl,socket,hashlib,json,subprocess as sp,tempfile,shutil,ipaddress,queue,threading,re,contextlib
from host import check,sha,store,request
ROOT=Path(__file__).resolve().parent
def digest(p):return sha(p.read_bytes())
def read(p):return json.loads(p.read_bytes())
def files(p):return {f.relative_to(p).as_posix():digest(f) for f in sorted(p.rglob('*')) if f.is_file()}
def clean(work):
 return {**{k:v for k,v in os.environ.items() if k.upper() in ('WINDIR','SYSTEMDRIVE','SYSTEMROOT','PATHEXT')},'HOME':str(work),'USERPROFILE':str(work),'TMP':str(work),'TEMP':str(work),'TMPDIR':str(work),'PATH':'/usr/bin:/bin'}
def name_ok(s):
 check(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,54}',s) is not None,'node or repo syntax')
 return s
class Host:
 def __init__(self,name,ip,folder,tool,node):
  self.name=name_ok(name);self.ip=ip;self.work=folder/name;self.work.mkdir()
  self.p=sp.Popen([sys.executable,'-I','-B','-X','utf8',ROOT/'host.py'],cwd=self.work,env=clean(self.work),stdin=sp.PIPE,stdout=sp.PIPE)
  self.lines=queue.Queue()
  def pump():
   try:
    for line in self.p.stdout:self.lines.put(line)
   finally:self.lines.put(None)
  self.reader=threading.Thread(target=pump,daemon=True)
  self.reader.start()
  try:
   answer=self.send('init',name=name,ip=ip,ssl=str(tool),nodejs=str(node))
   check(answer==dict(pid=self.p.pid,ip=ip,node=name),'worker identity')
  except BaseException:
   self.stop();raise
 def send(self,command,**data):
  self.p.stdin.write(json.dumps(dict(command=command,**data)).encode()+b'\n');self.p.stdin.flush()
  raw=self.lines.get(timeout=32)
  if not raw:raise RuntimeError('host stopped: '+self.name+' during '+command)
  return json.loads(raw)
 def stop(self):
  with contextlib.suppress(OSError):self.p.stdin.close()
  try:self.p.wait(15)
  except sp.TimeoutExpired:self.p.kill();self.p.wait(5)
  self.reader.join(2)
  self.p.stdout.close()
  return self.p.returncode
class Endpoint:
 def __init__(self,host,alias,dns,spec):
  self.host=host;self.ip=host.ip;self.name=dns;self.role=alias;self.done=False;self.calls=[];self.der=None
  bound=host.send('reserve',alias=alias)
  check(bound['ip']==host.ip,'address binding')
  self.port=bound['port']
  if spec:self.activate(spec)
 @property
 def address(self):return self.name+':'+str(self.port)
 @property
 def peer(self):return dict(ip=self.ip,port=self.port,dns=self.name,der=self.der)
 @property
 def target(self):return 'tls://'+self.ip+':'+str(self.port)+'#'+self.name
 def activate(self,spec):
  cert,key,minimum,maximum,curve=spec
  crt=Path(cert).read_text('ascii')
  self.der=sha(ssl.PEM_cert_to_DER_cert(crt.split('-----END CERTIFICATE-----')[0]+'-----END CERTIFICATE-----'))
  self.host.send('activate',alias=self.role,crt=crt,key=Path(key).read_text('ascii'),min=int(minimum),max=int(maximum),curve=curve)
 def check(self,ca):
  body,meta=request(self.peer,'/status',ca)
  check(meta['status']==200 and json.loads(body)['role']==self.role,'wrong site')
  self.calls.append({'tls':meta['tls'],'cipher':meta['cipher']})
  return meta['der']
 def close(self):
  if not self.done:
   record=self.host.send('close',alias=self.role)
   self.done=record['closed']
   check(self.done,'incomplete release')
class Pool:
 def __init__(self,work,openssl,node,seq):
  self.tool=openssl;self.node=node;self.root=work
  self.index=seq;self.hosts={};self.endpoints=[];self.exits={}
 def host(self,n):
  if n not in self.hosts:
   # Each instance is restricted to its assigned loopback block.
   ip='127.0.'+str(self.index)+'.'+str(2+len(self.hosts))
   check(ipaddress.ip_address(ip).is_loopback and len(self.hosts)<200,'loopback only')
   self.hosts[n]=Host(n,ip,self.root,self.tool,self.node)
  return self.hosts[n]
 def reserve(self,node,alias,name,spec=None):
  x=Endpoint(self.host(node),alias,name,spec);self.endpoints.append(x);return x
 def stop(self):
  for n,h in self.hosts.items():self.exits[n]=h.stop()
  check(all(i==0 for i in self.exits.values()),'worker cleanup')
 def stats(self):
  return {n:dict(ip=h.ip,pid=h.p.pid,ports=h.send('stats')) for n,h in self.hosts.items()}
 def courier(self,flow,case,folder,offline):
  self.flow=flow;self.sender=a=self.host(flow['sender']);self.receiver=b=self.host(flow['receiver'])
  check(a!=b,'two distinct offices required')
  self.transport=None
  self.entries={}
  for host,role,src,runner in [(a,'publish','publish.mjs','dispatch.mjs'),(b,'receive','receive.py','consume.py')]:
   directory=Path('apps')/name_ok(flow['repositories'][role])
   for target in [host.work/directory,folder/host.name/directory]:
    target.mkdir(parents=True)
    shutil.copyfile(case/src,target/src)
    shutil.copyfile(ROOT/runner,target/runner)
   self.entries[role]=(directory/src).as_posix()
  pub=a.send('signer')['public']
  (b.work/'sender.pem').write_text(pub,'ascii')
  (folder/a.name/'signer.pem').write_text(pub,'ascii')
 def exchange(self,k,dest):
  a,b=self.sender,self.receiver
  step=self.flow['steps'][k-1]
  endpoint=self.delivery
  dest.mkdir()
  early=None
  if endpoint:
   _,early=request(endpoint.peer,'/delivery/'+str(k),b.work/'authority.pem')
   check(early['status']==404,'future item visible')
  publication=a.send('publish',alias=self.transport.role if endpoint else '',stage=k,entry=self.entries['publish'],input=dict(stage=k,name=a.name,data=step['input']))
  self.plant.before_accept(k,dest,publication)
  posted=a.work/'outbox.json'
  if not endpoint:
   shutil.copyfile(posted,b.work/'drop.tmp')
   os.replace(b.work/'drop.tmp',b.work/'mailbox.json')
  reply=b.send('receive',stage=k,sender=a.name,entry=self.entries['receive'],peer=endpoint.peer if endpoint else None,hash=publication['payload'],context=step['context'])
  check(posted.read_bytes()==(b.work/'inbox.json').read_bytes(),'payload changed')
  for f,name in [(posted,'outbox.json'),(b.work/'inbox.json','inbox.json'),(b.work/'verified','document.json'),(b.work/'signature','detached.sig'),(b.work/'sender.pem','sender.pem')]:shutil.copyfile(f,dest/name)
  store(dest/'result.json',reply.pop('response'))
  store(dest/'trace.json',dict(at=step['at'],sender=a.name,receiver=b.name,stage=k,
    published=publication,received=reply,early=early,source=self.entries,transport='tls' if endpoint else 'file'))
