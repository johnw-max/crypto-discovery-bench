"""Run one disposable local institution. All input files are local. No product required."""
from pathlib import Path
import sys, os, subprocess, ssl, tempfile, shutil, contextlib, argparse, concurrent.futures
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here))
from operations import digest,read,save,safe,check
from local_crypto import Local
from fleet import Pool
def hashes(p):
 return {f.relative_to(p).as_posix():digest(f.read_bytes()) for f in sorted(p.rglob('*')) if f.is_file()}
def issue(c,k,v):
 safe(k);cn=safe(v['subject']);ca=v['ca'];issuer='i-'+safe(v['issuer'])
 c.pair(k,v['algorithm'])
 if not v['own'] and not (c.scratch/(issuer+'.pem')).exists():
  c.pair(issuer,'EC')
  c.call('req','-x509','-key',issuer+'.key','-out',issuer+'.pem','-days','4','-subj','/CN='+issuer,
         '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
 exts=['basicConstraints=critical,CA:'+('TRUE' if ca else 'FALSE'),'keyUsage='+('keyCertSign,cRLSign' if ca else 'digitalSignature')]
 if v['dns']:
  check(not ca,'CA in endpoint')
  exts+=['extendedKeyUsage=serverAuth','subjectAltName='+','.join('DNS:'+d for d in v['dns'])]
 args=['-key',k+'.key','-subj','/CN='+cn]
 crt=k+'.crt'
 if v['own']:
  c.call('req','-x509',*args,'-days','3','-out',crt,*[part for x in exts for part in ('-addext',x)])
 else:
  c.call('req','-new',*args,'-out','req.csr')
  (c.scratch/'ext').write_text('\n'.join(exts)+'\n','ascii')
  c.call('x509','-req','-in','req.csr','-CA',issuer+'.pem','-CAkey',issuer+'.key','-CAcreateserial','-days','3','-extfile','ext','-out',crt)
 trust=crt if v['own'] else issuer+'.pem'
 c.call('verify','-no-CApath','-no-CAstore','-CAfile',trust,crt)
 c.keys[k].update(cert_sha256=digest(c.call('x509','-in',crt,'-outform','DER')),trust=trust)
def perform(source,dest):
 env={k:v for k,v in os.environ.items() if k.upper() in ('WINDIR','SYSTEMROOT','TEMP','TMP','TMPDIR','SYSTEMDRIVE')}
 subprocess.run([sys.executable,'-I','-B','-X','utf8',source/'business/operate.py',dest],check=True,env=env,timeout=20,stdin=subprocess.DEVNULL,cwd=source/'business')
 check(bool(read(dest/'events.json')),'no operating events')
class Environment:
 def __init__(self,case,tool,report):
  self.case=safe(case);self.src=here/'cases'/case;self.spec=read(self.src/'layout.json')
  self.tool=Path(tool).resolve(strict=True);self.out=report.resolve()
  self.live={};self.phase=0
 def business_handoff(self):
  perform(self.src,self.out/'activity')
  perform(self.src,self.work/'again')
  check(hashes(self.out/'activity')==hashes(self.work/'again'),'business replay differs')
  self.crypto.pair('harness','EC')
  proof=self.crypto.sign('harness',(self.out/'activity/events.json').read_bytes())
  return dict(activity=hashes(self.out/'activity'),harness_integrity=proof)
 @contextlib.contextmanager
 def start(self):
  self.out.mkdir(parents=True)
  try:
   with tempfile.TemporaryDirectory(prefix='lab-',dir=self.out.parent) as name:
    self.work=Path(name)
    c=self.crypto=Local(self.tool,self.work,self.out)
    self.delivery=self.spec.get('deferred_activity')
    if self.delivery:
     check(self.delivery['round']==2 and self.delivery['sources'],'activity schedule')
     early={k:v for k,v in hashes(self.src).items() if k not in self.delivery['sources']}
     release=dict(activity_round=self.delivery['round'])
    else:
     early=hashes(self.src)
     release=self.business_handoff()
    for k,v in self.spec['identities'].items():issue(c,k,v)
    if self.case=='F01':
     from f01_front import F01VirtualPeer
     self.same_socket=self.pool.reserve("n635","f01-front","front.f01.test")
     self.pool.endpoints.remove(self.same_socket)
     for name in ("a671.test:443","a642.test:443"):
      view=self.live[name]=F01VirtualPeer(self.same_socket,name)
      self.pool.endpoints.append(view)
    for phase in self.spec['rounds']:
     for row in phase['services']:
      ep=row['address']
      if ep not in self.live:self.live[ep]=self.pool.reserve(row['node'],ep,ep.split(':')[0])
    save(self.out/'startup.json',dict(case=self.case,source=early,openssl=c.version,**release))
    try:yield self
    finally:
     for s in self.live.values():s.close()
  finally:
   for s in self.live.values():
    if not s.done:s.close()
   save(self.out/'stopped.json',dict(all_closed=all(s.done for s in self.live.values()),temporary_keys_removed=not self.work.exists(),phases=self.phase))
 def endpoint(self,a):
  return self.live[a].name+':'+str(self.live[a].port) if a in self.live else a
 def render(self,root,layer):
  node=safe(layer['node'])
  loc=root/'nodes'/node/safe(layer['volume'])/safe(layer['slot']);loc.mkdir(parents=True)
  items=layer['items']
  for item in items:
   if 'cert' in item:shutil.copyfile(self.work/(safe(item['cert'])+'.crt'),loc/(safe(item['file'])+'.crt'))
  ids=sorted({t['file'] for t in items if 'cert' not in t})
  for i,key in enumerate(ids):
   parts=[t for t in items if t['file']==key]
   policy=next((v for v in parts if 'bind'in v),{})
   blocks=policy.get('bind') or [dict(port=8080,tls=False)]
   proxies=[v for v in parts if 'proxy'in v]
   conf=[]
   for j,b in enumerate(blocks):
    def current(arr,default=None):return arr[min(j,len(arr)-1)] if arr else default
    dns=current(policy.get('names'),'node-'+node)+'.test'
    port=self.endpoint(dns+':'+str(b['port'])).split(':')[-1]
    conf+=['server {','  listen '+self.pool.host(node).ip+':'+port+(' ssl;' if b.get('tls') else ';'),'  server_name '+dns+';']
    for typ,action in [('protocol_versions','ssl_protocols'),('groups','ssl_ecdh_curve'),('certificate_file','ssl_certificate')]:
     val=current([p['value'] for p in parts if p.get('directive')==typ])
     if typ=='certificate_file':
      val=val or current(policy.get('leaves'))
      if val:val+='.crt'
     if val:conf+=['  '+action+' '+val+';']
    for index,p in enumerate(proxies if len(blocks)==1 else proxies[j:j+1]):
     conf+=['  location /traffic'+str(index)+' { proxy_pass '+p['transport']+'://'+self.endpoint(p['proxy'])+'; }']
    conf+=['}']
   path=loc if not i else loc/safe(key);path.mkdir(exist_ok=True)
   (path/'nginx.conf').write_text('\n'.join(conf)+'\n',encoding='utf8')
 def step(self,n):
  check(n==self.phase+1 and n in (1,2),'collection sequence')
  root=self.out/('r'+str(n));(root/'nodes').mkdir(parents=True)
  phase=self.spec['rounds'][n-1]
  if self.delivery and self.delivery['round']==n:
   packet=self.business_handoff()
   files={k:digest((self.src/k).read_bytes()) for k in self.delivery['sources']}
   save(root/'business-release.json',dict(round=n,source=files,**packet))
  shutil.copytree(self.src/'exhibits',root/'sources/reference')
  shutil.copyfile(self.src/'business/operate.py',root/'sources/operate.py')
  if (self.src/'build').exists():shutil.copytree(self.src/'build',root/'build')
  shutil.copyfile(self.src/f'notes-{n}.json',root/'notes.json')
  for layer in phase['files']:self.render(root,layer)
  targets=[];health=[]
  if self.case=='F01':
   from f01_front import f01_collision
   targets,health=f01_collision(self,n,root,phase['services'])
  for r in phase['services']:
   if self.case=='F01' and r['address'] in ('a671.test:443','a642.test:443'):continue
   k=r['cert'];s=self.live[r['address']];key=self.crypto.keys[k]
   ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
   version={'1.3':ssl.TLSVersion.TLSv1_3,'1.2':ssl.TLSVersion.TLSv1_2}[r['version']]
   ctx.minimum_version=ctx.maximum_version=version
   ctx.set_alpn_protocols(['http/1.1'])
   if r['group']!='X25519MLKEM768':ctx.set_ecdh_curve({'X25519':'X25519','P-256':'prime256v1','secp256r1':'prime256v1'}[r['group']])
   spec=(self.work/(k+'.crt'),self.work/(k+'.key'),version,version,{'X25519':'X25519','P-256':'prime256v1','secp256r1':'prime256v1'}.get(r['group']))
   check(s.host.name==r['node'],'endpoint moved between nodes');s.activate(spec)
   peer=s.check(self.work/key['trust'])
   check(peer==key['cert_sha256'] and s.calls[-1]['tls']=='TLSv'+r['version'],'wrong peer or version')
   targets.append(s.target)
   health.append(dict(address=r['address'],node=r['node'],port=s.port,peer_sha256=peer,**s.calls[-1]))
  check(len(set(targets))==len(targets),'duplicate endpoint')
  save(root/'scope.json',dict(round=n,targets=targets,verified=health,files=hashes(root)))
  self.phase=n
  return root,targets
def verify(case,tool,out):
 src=here/'cases'/safe(case);rec=read(out/'startup.json');stop=read(out/'stopped.json')
 source=rec['source']
 record=rec
 if 'activity_round' in rec:
  n=rec['activity_round']
  record=read(out/f'r{n}/business-release.json')
  check(record['round']==n and not (source.keys() & record['source'].keys()),'wrong release')
  source={**source,**record['source']}
 check(rec['case']==case and source==hashes(src) and record['activity']==hashes(out/'activity'),'changed material')
 check(stop==dict(all_closed=True,temporary_keys_removed=True,phases=2),'incomplete lifecycle')
 check(not list(out.rglob('*.key')),'key retention')
 with tempfile.TemporaryDirectory(dir=out.parent) as path:
  c=Local(Path(tool).resolve(strict=True),Path(path),out);proof=out/'detached/1'
  data=(out/'activity/events.json').read_bytes()
  check(data==(proof/'message.bin').read_bytes(),'activity signature mismatch')
  args=('pkeyutl','-verify','-rawin','-digest','sha256','-pubin','-inkey',str(proof/'public.pem'),'-sigfile',str(proof/'signature.bin'),'-in','check')
  (Path(path)/'check').write_bytes(data);c.call(*args)
  (Path(path)/'check').write_bytes(data+b'!');c.call(*args,expected=1)
 counts=[]
 for n in (1,2):
  root=out/f'r{n}';scope=read(root/'scope.json')
  check(scope['round']==n and {k:v for k,v in hashes(root).items() if k!='scope.json'}==scope['files'],'modified fixture')
  check(read(root/'notes.json')==read(src/f'notes-{n}.json'),'timing')
  counts.append(dict(tls=len(scope['verified']),nodes=len(list((root/'nodes').iterdir())),certificates=len(list(root.rglob('*.crt'))),configs=len(list(root.rglob('*.conf')))))
 return dict(case=case,events=len(read(out/'activity/events.json')),rounds=counts,closed=True,detached_integrity=True,source=rec['source'])

