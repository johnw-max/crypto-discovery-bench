"""Two-hop, pinned loopback transport and the lifecycle of a native index utility."""
from pathlib import Path
import os,sys,ssl,hashlib,subprocess as sp,json,shutil,base64
from host import request
from fleet import ROOT,read,digest,clean,sha,store,check
class Plant:
 def __init__(self,pool,unit,output,package):
  self.p=pool;self.u=unit;self.out=output;self.package=package
  self.cfg=c=read(unit/'plant.json')
  self.folder=pool.root/'provision';self.folder.mkdir()
  self.a=a=pool.sender;self.b=b=pool.receiver
  self.cur=pool.transport=None
  self.front=None;self.cert={};self.issuers={}
  self.flow=pool.flow
  self.repo=b.work/'apps'/self.flow['repositories']['receive']
  target=output/'repos'/b.name/'apps'/self.repo.name
  for f in [unit/'main.go',ROOT/'attest.mts']+([ROOT/'journal.c'] if c['journal'] else []):
   for t in (target,self.repo):shutil.copyfile(f,t/f.name)
  self.bin=b.work/'bin';self.bin.mkdir()
  self.items=read(package/'recipe.json')
  store(output/'build.json',self.items)
  for row in self.items:
   f=package/row['name']
   check(f.parent==package and row['sha256']==digest(f) and not f.is_symlink(),'package identity')
   if row['target']=='windows':shutil.copyfile(f,self.bin/f.name)
  self.issue_authority('A')
  self.issue_authority('B')
  if self.flow['mode']=='tls':
   self.cur=pool.transport=pool.reserve(a.name,'dispatch','dispatch-'+a.name+'.test')
   if any(t['via'] for t in c['history']):
    self.front=pool.reserve(b.name,'handoff',c['service']+'-'+b.name+'.test')
  pool.gateway=self.front
 def cmd(self,*args,data=None,ok=True):
  task=sp.run([self.p.tool,*args],cwd=self.folder,env=clean(self.folder),input=data if data is not None else b'',capture_output=True,timeout=25)
  if ok:check(task.returncode==0,(args[0],task.stderr[-210:]))
  return task
 def key(self,name,kind):
  if not (self.folder/(name+'.key')).exists():
   conf=['EC','-pkeyopt','ec_paramgen_curve:prime256v1'] if kind=='EC' else ['RSA','-pkeyopt','rsa_keygen_bits:2048']
   self.cmd('genpkey','-algorithm',*conf,'-out',name+'.key')
 def issue_authority(self,name):
  root='anchor'+name;issuer='issuer'+name
  self.key(root,'EC');self.key(issuer,'EC')
  self.cmd('req','-new','-x509','-key',root+'.key','-days','6','-subj','/CN='+self.cfg['service']+' Root '+name,'-addext','basicConstraints=critical,CA:TRUE,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign','-out',root+'.crt')
  # Two generations have the same display name but different keys and trust anchors.
  self.issue(issuer,issuer,root,root,self.cfg['service']+' Issuing CA','basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign')
 def issue(self,file,key,ca,cakey,subject,ext):
  (self.folder/'cert.ext').write_text(ext+'\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n','ascii')
  self.cmd('req','-new','-key',key+'.key','-subj','/CN='+subject,'-out',file+'.csr')
  self.cmd('x509','-req','-in',file+'.csr','-CA',ca+'.crt','-CAkey',cakey+'.key','-days','3','-set_serial','0x'+os.urandom(15).hex(),'-extfile','cert.ext','-out',file+'.crt')
 def leaf(self,number,kind,kid,issuer,names,algorithm,identity):
  stem='issue'+number
  if stem in self.cert:return self.cert[stem]
  self.key(kid,algorithm)
  ext='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature'
  if names:ext+='\nextendedKeyUsage=serverAuth\nsubjectAltName='+','.join('DNS:'+n for n in names)
  else:ext+='\nextendedKeyUsage=codeSigning'
  self.issue(stem,kid,'issuer'+issuer,'issuer'+issuer,identity,ext)
  leaf=self.folder/(stem+'.crt');inter=self.folder/('issuer'+issuer+'.crt');anchor=self.folder/('anchor'+issuer+'.crt')
  full=self.folder/(stem+'.chain')
  full.write_bytes(leaf.read_bytes()+inter.read_bytes())
  spki=self.cmd('x509','-in',leaf,'-pubkey','-noout').stdout
  der=self.cmd('pkey','-pubin','-outform','DER',data=spki).stdout
  valid=['verify','-no-CApath','-no-CAstore','-CAfile',anchor,'-untrusted',inter,leaf]
  self.cmd(*valid)
  other='B' if issuer=='A' else 'A'
  # Same issuer label alone is never a sufficient trust check.
  foreign=self.cmd('verify','-no-CApath','-no-CAstore','-CAfile','anchor'+other+'.crt','-untrusted','issuer'+other+'.crt',leaf,ok=False)
  check(foreign.returncode==2,'control issuer unexpectedly trusted')
  result=dict(leaf=leaf,chain=full,key=self.folder/(kid+'.key'),ca=anchor,issuer=inter,
    meta=dict(cert=sha(ssl.PEM_cert_to_DER_cert(leaf.read_text('ascii'))),spki=sha(der),issuer=digest(inter),anchor=digest(anchor),dns=names,reject_other=foreign.returncode))
  self.cert[stem]=result
  return result
 def provision(self,n):
  c=self.cfg;step=c['history'][n-1];self.step=step
  a,b=self.a,self.b
  folder=self.folder/str(n);folder.mkdir()
  self.roles={};self.mounts=[]
  def add(node,volume):
   path=folder/node/volume;path.mkdir(parents=True);self.mounts.append((node,volume,path));return path
  self.add=add
  for role,spec in step['credentials'].items():
   s=self.cur if role=='dispatch' else self.front if role=='handoff' else None
   names=sorted({ep.name for k,ep in [('dispatch',self.cur),('handoff',self.front)] if ep and step['credentials'][k]['leaf']==spec['leaf']})
   ident=names[0] if names else c['utility']+' Index Signing'
   record=self.leaf(spec['leaf'],role,spec['kid'],spec['issuer'],names,spec['alg'],ident)
   self.roles[role]=record
   if s:
    s.activate((record['chain'],record['key'],772,772,'X25519'))
    s.check(record['ca'])
    path=add(s.host.name,role+'-store')
   else:
    path=add(b.name,'signing-store')
    shutil.copyfile(record['leaf'],b.work/'receipt.crt')
    shutil.copyfile(record['key'],b.work/'receipt.key')
   for f,name in [('leaf','service.crt'),('issuer','issuer.crt'),('ca','root.crt')]:shutil.copyfile(record[f],path/name)
  if self.cur:
   dest=self.front if step['via'] else self.cur
   self.p.delivery=dest
   shutil.copyfile(self.roles[dest.role]['ca'],b.work/'authority.pem')
   trust=add(b.name,'upstream-trust')
   rec=self.roles['dispatch']
   shutil.copyfile(rec['ca'],trust/'accepted.crt')
   shutil.copyfile(rec['issuer'],trust/'agency.crt')
   if self.front:
    b.send('route',alias=self.front.role,link=self.cur.peer,anchor=rec['ca'].read_text('ascii'))
    config=add(b.name,'edge')
    nginx=config/'nginx';nginx.mkdir()
    (nginx/'conf.d').mkdir()
    (nginx/'sites-available').mkdir()
    (nginx/'nginx.conf').write_text('events {}\nhttp {\n include conf.d/*.conf;\n}\n','ascii')
    port=self.front.port
    # Declarative export of the fixed local forwarder, not a running nginx daemon.
    endpoint=self.cur.address
    proxy='https://'+endpoint
    pre=''
    if c['backend']=='named':
     pre='upstream '+c['service']+' {\n server '+endpoint+';\n}\n';proxy='https://'+c['service']
    relay='proxy_pass '+proxy+';' if step['via'] else 'return 404;'
    server=('server {\n listen '+self.front.ip+':'+str(port)+' ssl;\n server_name '+self.front.name+';\n ssl_protocols TLSv1.3;\n'
           ' ssl_certificate /handoff-store/service.crt;\n ssl_certificate_key /runtime/transient.key;\n'
           ' location /delivery/ {\n  proxy_ssl_server_name on;\n  proxy_ssl_name '+self.cur.name+';\n  proxy_ssl_verify on;\n  proxy_ssl_verify_depth 2;\n  proxy_ssl_trusted_certificate /upstream-trust/accepted.crt;\n  '+relay+'\n }\n'
           ' # location /previous/ { proxy_pass https://previous-'+self.a.name+'.test:8443; }\n}\n')
    (nginx/'conf.d/route.conf').write_text((pre if step['via'] else '')+server,'ascii')
    (nginx/'sites-available/standby.conf').write_text('server {\n location /archive/ { proxy_pass https://standby-'+self.a.name+'.test:9443; }\n}\n','ascii')
  else:self.p.delivery=None
  if n==1:
   store1=add(self.a.name,'issuance')
   selected=self.roles['dispatch'] if self.cur else self.roles['index']
   shutil.copyfile(selected['leaf'],store1/'edition.crt')
  elif c['archive']=='refresh':
   store2=add(self.a.name,'issuance')
   selected=self.roles['dispatch'] if self.cur else self.roles['index']
   shutil.copyfile(selected['leaf'],store2/'edition.crt')
 def reload(self,n):
  reply=self.b.send('reload',alias=self.front.role)
  check(reply['via']==self.step['via'],'misloaded route')
  self.loaded=reply;return reply
 def ready(self,n):
  if self.front and n==1:self.reload(n)
 def before_accept(self,n,folder,publication):
  if n!=2 or not self.front:return
  if self.cfg['history'][0]['via']==self.step['via']:
   self.reload(n);return
  disk=self.b.work/'edge/nginx/conf.d/route.conf'
  def witness():
   body,meta=request(self.front.peer,'/delivery/2',self.roles['handoff']['ca'])
   check(meta['status']==(200 if self.loaded['via'] else 404),'route observation')
   if meta['status']==200:check(sha(body)==publication['payload'],'wire digest')
   return dict(disk=digest(disk),loaded=self.loaded,observed=meta)
  pre=witness();self.reload(n);post=witness()
  check(pre['disk']==post['disk']==post['loaded']['sha']!=pre['loaded']['sha'],'change isolation')
  check(pre['observed']['der']==post['observed']['der'] and pre['observed']['status']!=post['observed']['status'],'route unchanged')
  store(folder/'reload.json',dict(input=publication['payload'],before=pre,after=post))
 def complete(self,n,out):
  b=self.b;c=self.cfg;ex=out/'exchange'
  obs=out/'technical';obs.mkdir()
  engines=[i for i in self.items if i['target']=='windows']
  check(all(digest(self.bin/i['name'])==i['sha256'] for i in engines),'binary deployment')
  rec=b.send('index',binary=c['utility']+'.exe',program=str(self.repo.relative_to(b.work)/'attest.mts'),journal=c['journal'],step=n,expected={i['name']:i['sha256'] for i in engines})
  for fn in ('index.json','receipt.crt','receipt.sig','attestation.json'):shutil.copyfile(b.work/fn,obs/fn)
  self.cmd('dgst','-sha256','-verify',self.export_public(obs),'-signature',obs/'receipt.sig',obs/'index.json')
  evidence=read(obs/'attestation.json')
  check(evidence['input']==digest(ex/'document.json') and evidence['stage']==n and evidence['identity']==self.roles['index']['meta']['spki'],'binding')
  check(evidence['digest']==hashlib.sha384((obs/'index.json').read_bytes()).hexdigest(),'digest')
  if c['journal']:
   check(rec['native_digest']==evidence['digest'],'journal disagreement')
   shutil.copyfile(b.work/'journal.out',obs/'journal.out')
  for row in self.items:
   if row['target']=='linux' and n not in c['distribution']:continue
   native=row['target']=='windows'
   origin=(self.bin if native else self.package)/row['name']
   copy=out/'software'/(b.name if native else self.a.name)/('bin' if native else 'releases')
   copy.mkdir(parents=True,exist_ok=True);shutil.copyfile(origin,copy/row['name'])
  # The Linux artifact is a release to inspect. It never runs on this Windows host.
  if self.front:
   rec['forwarding']=b.send('ledger',alias=self.front.role)
   rec['policy']=self.loaded
   entries=[x for x in rec['forwarding'] if x['step']==n and x['status']==200]
   if (ex/'reload.json').is_file():
    check(entries and entries[0]['sha256']==digest(ex/'inbox.json'),'control response')
    rec['separate_control']=entries.pop(0)
   check(len(entries)==int(self.step['via']),'expected forwarding')
   if entries:check(entries[0]['sha256']==digest(ex/'inbox.json') and entries[0]['der']==self.cur.der,'upstream changed')
  store(obs/'trace.json',dict(stage=n,host=b.name,delivery=self.p.delivery.role if self.p.delivery else 'file',credentials={k:v['meta'] for k,v in self.roles.items()},result=rec))
  parts={x.name:digest(x) for x in obs.iterdir() if x.is_file()}
  store(obs/'operation.json',dict(office=b.name,stage=n,document=digest(ex/'document.json'),signed_mail=digest(ex/'outbox.json'),parts=parts))
  self.cmd('dgst','-sha256','-sign',self.roles['index']['key'],'-out',obs/'operation.sig',obs/'operation.json')
 def export_public(self,obs):
  pub=obs/'receipt.pem'
  self.cmd('x509','-in',obs/'receipt.crt','-pubkey','-noout','-out',pub)
  return pub
