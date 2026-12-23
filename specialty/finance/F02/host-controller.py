"""F02 typed host-side local Docker controller; no daemon/socket exposed."""
import hashlib,ipaddress,json,os,re,subprocess,sys,threading,time,shutil,stat,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from local_engine import verify_engine,command_prefix,command_env,spawn_flags,free_gib as free,mount_matches,canonical_host_path
NODE=os.environ["BENCH_NODE_IMAGE"]
PYTHON=os.environ["BENCH_PYTHON_IMAGE"]
OWNER='org.crypto-discovery-bench.finance.actor'
HEX=r'[a-f0-9]{32}'
NET=r'f02-live-'+HEX
OFF=r'f02-(custody|inbox)-'+HEX
ROLES={'clearing':(21001,PYTHON,{'ca.pem','role.pem','test.key','app.py','f02_boundary.py','feed.json','mark-clearing.json','envelope.json'}),
'workshop':(21003,PYTHON,{'ca.pem','role.pem','test.key','app.py','f02_boundary.py','mark-workshop.json'}),
'reconcile':(21002,NODE,{'ca.pem','role.pem','test.key','app.mjs','reconcile-intake.mjs','trusted-clearing-public.pem','assignment.json','payout.csv','mark-reconcile.json'}),
'custody':(21004,NODE,{'wallet-custody.mjs','wallet-policy.json'}),
'inbox':(21006,NODE,{'return-agent.mjs','return-window.mjs','trusted-relay.pem','notice.json','detached.sig','task.json'})}
def need(x,msg='F02 carrier request rejected'):
 if not x:raise ValueError(msg)
def safe(p,kind):
 for q in (p,*p.parents):
  st=q.lstat();need(not stat.S_ISLNK(st.st_mode) and not getattr(st,'st_file_attributes',0)&0x400 and q.resolve(strict=True)==q and not q.is_junction(),'unsafe path/reparse point')
 st=p.lstat();need(stat.S_ISDIR(st.st_mode) if kind=='dir' else stat.S_ISREG(st.st_mode),'unexpected path type')
 return st
def stable(p,maxsize=1048576):
 before=safe(p,'file');need(before.st_size<=maxsize,'file size limit')
 with p.open('rb') as f:data=f.read(maxsize+1)
 after=safe(p,'file');need(len(data)==before.st_size==after.st_size and before.st_ino==after.st_ino and before.st_mtime_ns==after.st_mtime_ns,'changed bytes')
 return data
def sha(p):return hashlib.sha256(stable(p)).hexdigest()
def exclusive(p,b):
 safe(p.parent,'dir');need(not p.exists() and not p.is_symlink(),'preexisting response refused')
 t=p.with_suffix('.tmp')
 with t.open('xb') as f:f.write(b)
 if sys.platform=='win32':os.rename(t,p)
 else:os.link(t,p);t.unlink()
 safe(p,'file')
def atomic(p,v):exclusive(p,json.dumps(v,ensure_ascii=False).encode('utf8'))
def request_gate(d,requests):
 safe(requests,'dir');safe(d,'dir');need(d.parent==requests and re.fullmatch(HEX,d.name),'unexpected request path')
 for q in (d/'result.json',d/'result.tmp'):
  need(not q.exists() and not q.is_symlink(),'replayed response refused before engine invocation')
 return json.loads(stable(d/'request.json',65536))
def reply(p):return dict(code=p.returncode,out=p.stdout,err=p.stderr)
def ok(p):need(p.returncode==0,p.stderr[-300:]);return p.stdout
def hex64(x):return bool(re.fullmatch('[a-f0-9]{64}',x))
def file_inventory(p):
 need(p.is_dir() and p.resolve()==p and not p.is_symlink() and not(p.is_junction()))
 children=list(p.iterdir());need(all(f.is_file() and f.resolve()==f and not f.is_symlink() and f.stat().st_size<=1048576 for f in children))
 return {f.name:sha(f) for f in children}
def run_policy(a):
 # Exact role names, source path, images, resource limits, security flags and commands.
 if a[:2]==['run','-d']:
  name=a[3];m=re.fullmatch('('+NET+r')-(clearing|workshop|reconcile|task)',name)
  need(m and a[2]=='--name');net,role=m.groups();kind='reconcile' if role=='task' else role
  uid,image,files=ROLES[kind];label='bench.clearing='+net
  expected=['run','-d','--name',name]
  if role=='clearing':expected+=['--network-alias','clearing']
  expected+=['--label',label,'--network',net,'--user',f'{uid}:{uid}','--read-only','--cap-drop','ALL',
    '--security-opt','no-new-privileges','--pids-limit','32','--memory','96m','--cpus','0.35','--tmpfs','/tmp:size=8m,mode=1777',
    '--mount',f'type=bind,source=/bridge/sealed/{name},target=/stage,readonly','--pull','never']
  tail=a[len(expected):];need(a[:len(expected)]==expected)
  if role=='clearing':
   head=[image,'python','-I','-B','/stage/app.py','/stage/ca.pem','/stage/role.pem','/stage/test.key','/stage/envelope.json']
   need(tail[:len(head)]==head and tail[-1:] == ['clearing'] and len(tail) in (len(head)+2,len(head)+3) and all(hex64(x) for x in tail[len(head):-1]))
  elif role=='workshop':
   need(tail==[image,'python','-I','-B','/stage/app.py','8443','/stage/ca.pem','/stage/role.pem','/stage/test.key','/tmp/received.json','workshop'])
  else:need(tail==['--entrypoint','node',image,'/stage/app.mjs'])
  return name,kind,files,net,label,False,96
 need(a[:2]==['run','--name']);name=a[2];m=re.fullmatch(OFF,name);need(m)
 kind=m.group(1);uid,image,files=ROLES[kind];mem=192 if kind=='custody' else 128
 label='bench.f02='+name;program='wallet-custody.mjs' if kind=='custody' else 'return-agent.mjs'
 expected=['run','--name',name,'--label',label,'--pull=never','--rm','-i','--network=none','--log-driver=none','--user',f'{uid}:{uid}',
 '--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=48','--cpus=0.5',f'--memory={mem}m','--workdir=/stage',
 '--mount',f'type=bind,source=/bridge/sealed/{name},target=/stage,readonly','--entrypoint','node',image,'/stage/'+program]
 need(a==expected)
 return name,kind,files,None,label,True,mem
class Control:
 def __init__(self,root):
  self.root=root;self.bridge=root/'bridge';self.private=root/'private-sealed';self.private.mkdir();self.token=root.name;self.containers={};self.networks={};self.streams=[];self.lock=threading.RLock()
  self.config=root/'host-docker-config';self.config.mkdir();(self.config/'config.json').write_text('{}')
  self.engine=verify_engine(json.loads(stable(root/'engine.json',65536)))
  (root/'receipts').mkdir()
  self.prefix=command_prefix(self.engine,self.config)
 def cmd(self,a,timeout=25):return subprocess.run([*self.prefix,*a],capture_output=True,text=True,encoding='utf8',timeout=timeout,env=command_env(),**spawn_flags())
 def identify(self,kind,value):
  table=self.containers if kind=='container' else self.networks
  names=[n for n,r in table.items() if value in (n,r['id'])]
  need(len(names)==1,'not owned by this run');return names[0]
 def verify(self,kind,name,missing=False):
  table=self.containers if kind=='container' else self.networks
  ident=table[name]['id'];p=self.cmd([kind,'inspect',ident])
  if p.returncode:
   need(missing and re.search(r'no such|not found',p.stderr,re.I),'inspection failed');return p
  row,=json.loads(p.stdout)
  table=self.containers if kind=='container' else self.networks
  labels=row['Config']['Labels'] if kind=='container' else row['Labels']
  need(labels.get(OWNER)==self.token and row['Name'].lstrip('/')==name,'resource owner mismatch')
  need(table[name]['id'] in (name,row['Id']),'resource id changed');table[name]['id']=row['Id']
  if kind=='container':
   kind0=table[name]['role'];uid,image,_=ROLES[kind0];h=row['HostConfig'];mount,=row['Mounts']
   need(row['Image']==image and row['Config']['User']==f'{uid}:{uid}' and h['ReadonlyRootfs'] and h['NetworkMode']==(table[name]['net'] or 'none') and not h.get('PortBindings') and not h.get('Privileged') and not h.get('CapAdd') and not h.get('PublishAllPorts') and 'ALL' in [x.upper() for x in h['CapDrop']], 'actual role boundary mismatch')
   need(mount['Type']=='bind' and mount['Destination']=='/stage' and not mount['RW'],'actual mount mismatch')
   stream=table[name]['stream'];need(h.get('Memory')==table[name]['mem']*2**20 and h.get('PidsLimit')==(48 if stream else 32) and h.get('NanoCpus')==(500000000 if stream else 350000000) and h.get('AutoRemove')==stream and any(x in ('no-new-privileges','no-new-privileges=true','no-new-privileges:true') for x in (h.get('SecurityOpt') or [])) and (not stream or h.get('LogConfig',{}).get('Type')=='none'),'actual runtime resource/security policy')
   need(mount_matches(mount['Source'],self.private/name,self.engine['platform']),'actual mount source mismatch')
   need(file_inventory(self.private/name)==table[name]['files'],'role copy mutated')
  else:need(row['Internal'] is True and row['Driver']=='bridge' and labels.get('bench.clearing')==name,'private network policy mismatch')
  atomic(self.root/'receipts'/(name+'.inspect-'+uuid.uuid4().hex+'.json'),row)
  return p
 def image(self,image):
  need(image in (NODE,PYTHON));p=self.cmd(['image','inspect',image]);row,=json.loads(ok(p));cfg=row['Config']
  need(row['Id']==image and row['Architecture']=='amd64' and row['Os']=='linux' and not cfg.get('Volumes') and not cfg.get('Healthcheck') and not cfg.get('ExposedPorts') and (image!=PYTHON or not cfg.get('Entrypoint')),'image policy')
  return p
 def fresh(self,kind,name):
  p=self.cmd([kind,'inspect',name]);need(p.returncode!=0 and re.search('no such|not found',p.stderr,re.I),'resource already exists')
 def admission(self,name,mem):
  current=free();required=float(os.environ["BENCH_RESERVE_GIB"])+.15+mem/1024
  atomic(self.root/'receipts'/(name+'.admission.json'),dict(free_gib=current,required_gib=required,allowed=current>=required))
  need(current>=required,'host memory floor')
 def launch(self,a,d):
  name,role,files,net,label,stream,mem=run_policy(a)
  if net:self.identify('network',net);self.verify('network',net)
  self.fresh('container',name);need(name not in self.containers)
  incoming=self.bridge/'sealed'/name;inventory=file_inventory(incoming);need(set(inventory)==files,'unexpected role mount files')
  source=self.root/'source'/'overlay'
  code={'clearing':{'app.py':'f02-isolation-server.py','f02_boundary.py':'f02_boundary.py'},
        'workshop':{'app.py':'f02-isolation-client.py','f02_boundary.py':'f02_boundary.py'},
        'reconcile':{'app.mjs':'f02-assets/reconcile-receiver.mjs','reconcile-intake.mjs':'f02-assets/reconcile-intake.mjs'},
        'custody':{'wallet-custody.mjs':'f02-assets/wallet-custody.mjs','wallet-policy.json':'f02-assets/wallet-policy.json'},
        'inbox':{'return-agent.mjs':'f02-assets/return-agent.mjs','return-window.mjs':'f02-assets/return-window.mjs'}}[role]
  for fn,rel in code.items():need(inventory[fn]==sha(source/rel),'static approved role code mismatch')
  for fn in files:
   data=stable(incoming/fn)
   if fn.endswith('.json'):json.loads(data)
   elif fn.endswith('.pem'):need(data.startswith(b'-----BEGIN CERTIFICATE-----') or data.startswith(b'-----BEGIN PUBLIC KEY-----'),'invalid role public identity')
   elif fn=='test.key':need(data.startswith(b'-----BEGIN PRIVATE KEY-----'),'unexpected temporary synthetic test key')
  src=self.private/name;src.mkdir()
  for fn in sorted(files):
   with (src/fn).open('xb') as f:f.write(stable(incoming/fn))
  need(file_inventory(src)==inventory and file_inventory(incoming)==inventory,'sealed source copy mismatch')
  self.image(ROLES[role][1]);self.admission(name,mem)
  self.containers[name]=dict(id=name,role=role,net=net,label=label,files=inventory,stream=stream,mem=mem)
  atomic(self.root/'receipts'/(name+'.source.json'),dict(actor=role,sha256=inventory))
  mapped=f'type=bind,source={src},target=/stage,readonly'
  cmd=[mapped if x==f'type=bind,source=/bridge/sealed/{name},target=/stage,readonly' else x for x in a]
  insert=4 if a[1]=='-d' else 3
  cmd[insert:insert]=['--label',OWNER+'='+self.token]
  create=['container','create','--platform','linux/amd64',*cmd[(2 if not stream else 1):]]
  made=self.cmd(create)
  if made.returncode:return reply(made)
  ident=made.stdout.strip();need(hex64(ident),'engine ID');self.containers[name]['id']=ident;self.verify('container',name)
  need(free()>=float(os.environ["BENCH_RESERVE_GIB"])+.15+mem/1024,'memory reserve changed before actual role start')
  if not stream:
   started=self.cmd(['container','start',ident]);return dict(code=started.returncode,out=ident+'\n' if started.returncode==0 else '',err=started.stderr)
  p=subprocess.Popen([*self.prefix,'container','start','--attach','--interactive',ident],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=command_env(),**spawn_flags())
  def writer():
   n=0
   try:
    while p.poll() is None:
     f=d/f'in-{n:08d}.bin'
     if f.exists():
      b=stable(f,32768);need(len(b)<=32768 and b.endswith(b'\n'));data=json.loads(b);need(type(data) is dict)
      p.stdin.write(b);p.stdin.flush();n+=1
     elif (d/'eof').exists():safe(d/'eof','file');p.stdin.close();return
     else:time.sleep(.02)
   except (OSError,ValueError) as e:print('input failure',name,type(e).__name__,flush=True)
  def reader(s,prefix):
   for i,b in enumerate(iter(s.readline,b'')):
    need(len(b)<=1048576)
    exclusive(d/f'{prefix}-{i:08d}.bin',b)
   with (d/(prefix+'-done')).open('xb'):pass
  ts=[threading.Thread(target=writer,daemon=True),threading.Thread(target=reader,args=(p.stdout,'out'),daemon=True),threading.Thread(target=reader,args=(p.stderr,'err'),daemon=True)]
  for t in ts:t.start()
  self.streams.append((p,ts,d))
  def wait():
   rc=p.wait()
   for t in ts[1:]:t.join()
   atomic(d/'result.json',dict(code=rc))
  threading.Thread(target=wait,daemon=True).start()
  return None
 def request(self,a,d):
  need(type(a) is list and all(type(x) is str and len(x)<4096 for x in a))
  if a[:2]==['image','inspect'] and len(a)==3:return reply(self.image(a[2]))
  if a[:2]==['network','create']:
   need(len(a)==8 and a[:4]==['network','create','--internal','--subnet'] and a[5]=='--label' and re.fullmatch(NET,a[7]) and a[6]=='bench.clearing='+a[7])
   subnet=ipaddress.ip_network(a[4]);need(subnet.prefixlen==28 and subnet.subnet_of(ipaddress.ip_network('10.254.242.0/24')))
   name=a[7];self.fresh('network',name);need(name not in self.networks);self.networks[name]=dict(id=name)
   p=self.cmd([*a[:-1],'--label',OWNER+'='+self.token,name])
   if p.returncode==0:
    ident=p.stdout.strip();need(hex64(ident));self.networks[name]['id']=ident;self.verify('network',name)
   else:
    self.fresh('network',name);self.networks.pop(name)
   return reply(p)
  if a[:1]==['run']:return self.launch(a,d)
  if a[:2] in (['network','inspect'],['container','inspect']) or a[:1]==['inspect']:
   kind='network' if a[0]=='network' else 'container';need(len(a)==(2 if a[0]=='inspect' else 3));name=self.identify(kind,a[-1]);return reply(self.verify(kind,name,True))
  if a[:1]==['ps']:
   need(len(a) in (4,5) and a[1]=='-aq' and a[-2]=='--filter' and (len(a)==4 or a[2]=='--no-trunc'))
   label=a[-1].removeprefix('label=');need(a[-1]=='label='+label)
   candidates=[n for n,r in self.containers.items() if r['label']==label]
   need(candidates or label.startswith('bench.clearing=') and label.removeprefix('bench.clearing=') in self.networks,'unowned filter')
   p=self.cmd([*a,'--filter','label='+OWNER+'='+self.token])
   for ident in ok(p).split(): 
    name=self.identify('container',ident) if hex64(ident) else next((n for n in candidates if self.containers[n]['id'].startswith(ident)),None)
    need(name in candidates);self.verify('container',name)
   return reply(p)
  if a[:3]==['network','ls','-q']:
   need(len(a)==5 and a[3]=='--filter' and a[4].startswith('label=bench.clearing='))
   name=a[4].removeprefix('label=bench.clearing=');need(name in self.networks)
   p=self.cmd([*a,'--filter','label='+OWNER+'='+self.token])
   for ident in ok(p).split():need(self.networks[name]['id'].startswith(ident));self.verify('network',name)
   return reply(p)
  if a[:2]==['network','rm']:
   need(len(a)==3);name=self.identify('network',a[2]);row,=json.loads(ok(self.verify('network',name)));need(not row.get('Containers'));return reply(self.cmd(['network','rm',self.networks[name]['id']]))
  if a[:1] in (['logs'],['wait']):
   need(len(a)==2);name=self.identify('container',a[1]);need(not self.containers[name]['stream']);self.verify('container',name);return reply(self.cmd([a[0],self.containers[name]['id']],timeout=25))
  if a[:1]==['stop']:
   need(len(a)==4 and a[1:3]==['--time','3']);name=self.identify('container',a[3]);need(not self.containers[name]['stream']);self.verify('container',name);return reply(self.cmd(['stop','--time','3',self.containers[name]['id']]))
  if a[:1]==['rm']:
   need(len(a)==2 or len(a)==3 and a[1]=='-f');name=self.identify('container',a[-1]);self.verify('container',name);return reply(self.cmd(['rm',*a[1:-1],self.containers[name]['id']]))
  raise ValueError('unsupported request')
 def cleanup(self):
  errors=[]
  for kind,rows in [('container',self.containers),('network',self.networks)]:
   for name in rows:
    try:
     if self.verify(kind,name,True).returncode==0:
      ok(self.cmd([kind,'rm',*(['--force'] if kind=='container' else []),rows[name]['id']]))
     need(self.verify(kind,name,True).returncode!=0)
    except Exception as exc:errors.append(dict(kind=kind,name=name,error=str(exc)));print('OWNED CLEANUP FAILURE',kind,name,type(exc).__name__,str(exc),flush=True)
  for kind,cmd0 in [('container',['ps','-aq','--no-trunc']),('network',['network','ls','-q','--no-trunc'])]:
   try:need(not ok(self.cmd([*cmd0,'--filter','label='+OWNER+'='+self.token])).strip(),'owned resources remain')
   except Exception as exc:errors.append(dict(kind=kind,error=str(exc)))
  removed=[]
  if not errors:
   # These are per-run synthetic transport private keys, not published evidence.
   # Delete only the exact mounted key copies after confirmed retirement.
   for name,row in self.containers.items():
    if 'test.key' not in row['files']:continue
    for folder in (self.private,self.bridge/'sealed'):
     try:
      key=folder/name/'test.key'
      need(key.resolve()==key and key.is_file() and not key.is_symlink() and sha(key)==row['files']['test.key'],'temporary key identity changed')
      key.unlink();removed.append(key.relative_to(self.root).as_posix())
     except Exception as exc:errors.append(dict(kind='key',name=name,error=str(exc)))
  atomic(self.root/'cleanup-receipt.json',dict(status='FAIL' if errors else 'PASS',errors=errors,containers=list(self.containers),networks=list(self.networks),temporary_test_keys_removed=removed))
  need(not errors,'owned cleanup failed')
if __name__=='__main__':
 root=Path(sys.argv[1]).resolve(strict=True);need(root.name.startswith('finance-'))
 c=Control(root);seen=set()
 try:
  while not(root/'STOP').exists():
   for d in (root/'bridge'/'requests').iterdir():
    if d.name in seen or not re.fullmatch(HEX,d.name) or d.resolve()!=d or not d.is_dir() or d.is_symlink() or d.is_junction() or not(d/'request.json').exists():continue
    seen.add(d.name)
    try:
     a=request_gate(d,root/'bridge'/'requests');res=c.request(a,d)
     if res is not None:atomic(d/'result.json',res)
    except Exception as exc:
     try:atomic(d/'result.json',dict(code=125,out='',err=str(exc)))
     except Exception:print('invalid or replay request refused',flush=True)
   time.sleep(.02)
 finally:c.cleanup()
