"""Strict local host controller for F03 carrier requests. No daemon API in benchmark."""
import ctypes, json, pathlib, re, subprocess, threading, time, hashlib, os, sys, uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from local_engine import verify_engine,command_prefix,command_env,spawn_flags,free_gib,host_path_matches
ROOT=Path(sys.argv[2] if len(sys.argv)>2 else sys.argv[1]).resolve(strict=True)
BRIDGE=Path(sys.argv[1]).resolve(strict=True) if len(sys.argv)>2 else ROOT/'bridge'
ENGINE=None
INSTALL=ROOT/'host-install'
import shutil
from stat import FILE_ATTRIBUTE_REPARSE_POINT
def plain(p):
 return p.resolve()==p and not p.is_symlink() and not p.is_junction() and not (getattr(p.lstat(),'st_file_attributes',0)&FILE_ATTRIBUTE_REPARSE_POINT)
IMAGES={'node':os.environ["BENCH_NODE_IMAGE"],'python':os.environ["BENCH_RUNTIME_IMAGE"]}
OWNER='org.crypto-discovery-bench.finance'
TOKEN=ROOT.name
ROLE=json.loads(Path(__file__).with_name('role-lock.json').read_bytes())
import ipaddress
POOL={str(v) for v in ipaddress.ip_network('10.254.243.0/24').subnets(new_prefix=28)}
HEX=r'[0-9a-f]{32}'; UUID=r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
CFG=ROOT/'host-docker-config'
def free():return free_gib()
def actor_admission(pending_fn, free_fn=free, clock=time.monotonic, sleep=time.sleep):
 current=free_fn(); pending=pending_fn(); reserve=float(os.environ["BENCH_RESERVE_GIB"])+0.15+192/1024*(pending+1); first=current
 since=clock()
 while current<reserve and pending and current>=float(os.environ["BENCH_RESERVE_GIB"]) and clock()-since<3:
  sleep(.05);current=free_fn();pending=pending_fn();reserve=float(os.environ["BENCH_RESERVE_GIB"])+0.15+192/1024*(pending+1)
 return {'initial_free_gib':first,'free_gib':current,'required_gib':reserve,'allowed':current>=reserve,'pending':pending,'wait_for_prior_actor_seconds':round(clock()-since,3)}
def need(ok,why='invalid request'):
 if not ok:raise ValueError(why)
def raw_atomic(p,b):
 need(plain(p.parent) and not p.exists() and not p.is_symlink(),'unsafe or duplicate output')
 t=p.parent/(p.name+'.'+uuid.uuid4().hex+'.tmp')
 with t.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 need(plain(t) and plain(p.parent),'unsafe response')
 if os.name=='nt':t.rename(p)
 else:os.link(t,p);t.unlink()
def atomic(p,v):raw_atomic(p,json.dumps(v,ensure_ascii=False).encode('utf8'))
def cmd(args):
 return subprocess.run([*command_prefix(ENGINE,CFG),*args],capture_output=True,text=True,encoding='utf8',errors='replace',timeout=25,env=command_env(),**spawn_flags())
def reply(p):return {'code':p.returncode,'out':p.stdout,'err':p.stderr}
def checked(p):
 need(p.returncode==0,p.stderr[-400:]);return p.stdout
def role_for(name):
 for role in ROLE:
  if re.fullmatch(r'f03-proof-'+re.escape(role)+r'-'+HEX,name):return role
 raise ValueError('unknown role name')
def file_hash(p):return hashlib.sha256(p.read_bytes()).hexdigest()
class Control:
 def __init__(self):
  self.owned={'container':{},'network':{}}; self.lock=threading.RLock();self.streams=[];self.pending=set();self.started=set()
 def identify(self,kind,ident):
  names=self.owned[kind]
  match=[n for n,v in names.items() if ident in (n,v)]
  need(len(match)==1,'not owned by this run')
  return match[0]
 def inspect(self,kind,name):
  return cmd([kind,'inspect',name])
 def verify(self,kind,name,permit_missing=False):
  p=self.inspect(kind,name)
  if p.returncode:
   need(permit_missing and re.search(r'no such (?:container|object|volume|network)|not found',p.stderr,re.I),'inspection failed')
   return p
  rows=json.loads(p.stdout);need(len(rows)==1);row=rows[0]
  labels=(row['Config']['Labels'] if kind=='container' else row['Labels'])
  need(labels.get(OWNER)==TOKEN and row['Name'].lstrip('/')==name,'owned resource identity differs')
  ident=self.owned[kind][name];need(ident==name or row['Id']==ident,'recorded engine ID differs')
  return p
 def create(self,kind,a):
  if kind=='network':
   name=a[-1];need(re.fullmatch(r'desk-f03-'+HEX,name))
   need(len(a)==9 and a[:5]==['create','--driver','bridge','--internal','--subnet'] and a[5] in POOL and a[6:]==['--label','bench.f03.link='+name,name])
   command=[*a[:-1],'--label',OWNER+'='+TOKEN,name]
  elif kind=='container':
   need(a[:2]==['create','--name']);name=a[2];role=role_for(name);r=ROLE[role];uid=r['uid'];kind_image=r['kind'];program=r['program']
   upload=BRIDGE/'sealed'/name/role;need(upload.is_dir() and all(plain(p) for p in (BRIDGE,BRIDGE/'sealed',upload.parent,upload)))
   app=INSTALL/name/role;need(not app.exists());app.mkdir(parents=True)
   for item in upload.iterdir():
    need(item.is_file() and plain(item) and item.stat().st_size<=1048576)
    (app/item.name).write_bytes(item.read_bytes())
   need({x.name for x in app.iterdir()}==set(r['source_hashes'])|set(r['dynamic']))
   need(all(x.is_file() and not x.is_symlink() and x.resolve()==x and x.stat().st_size<=1048576 for x in app.iterdir()))
   hashes={x.name:file_hash(x) for x in app.iterdir()}
   need(all(hashes[k]==v for k,v in r['source_hashes'].items()),'pinned role source mismatch')
   for f in r['dynamic']:
    body=(app/f).read_bytes()
    need(b'PRIVATE KEY-----' not in body,'private signing material outside scope')
    if f.endswith('.pem'):need(body.startswith(b'-----BEGIN PUBLIC KEY-----'),'public key required')
    elif f.endswith('.json'):
     data=json.loads(body);need(type(data) is dict,'role config')
     if f=='policy.json':need(data=={'role':'custody-desk'})
     if f=='role.json':need(data==r['role_config'],'role input contract differs')
   net=a[10].removeprefix('--network=') if len(a)>10 else ''
   # Discover exact network field, then verify the identical full argv.
   ns=[x[10:] for x in a if x.startswith('--network=')];need(len(ns)==1);net=ns[0]
   if role in ('n772','n365'): self.identify('network',net);need(re.fullmatch('[0-9a-f]{64}',net))
   else:need(net=='none')
   incoming='type=bind,source=/bridge/sealed/'+name+'/'+role+',target=/app,readonly'
   mapped='type=bind,source='+str(app)+',target=/app,readonly'
   expected=['create','--name',name,'--label','bench.f03='+name,'--rm','-i','--pull=never','--no-healthcheck','--user',f'{uid}:{uid}','--network='+net,'--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=48','--memory=192m','--cpus=0.5','--workdir=/tmp','--tmpfs',f'/tmp:rw,nosuid,nodev,noexec,uid={uid},gid={uid},mode=700,size=24m','--mount',incoming,'--entrypoint',kind_image,IMAGES[kind_image]]
   expected += ['/app/'+program] if kind_image=='node' else ['-I','-B','-X','utf8','/app/'+program,'openssl']
   need(a==expected,'F03 role create policy mismatch')
   command=[*expected[:3],'--label',OWNER+'='+TOKEN,'--platform','linux/amd64','--ipc','none',*expected[3:]]
   command=[mapped if x==incoming else x for x in command]
   atomic(ROOT/'receipts'/(name+'.source.json'),{'role':role,'sha256':hashes,'source':str(app)})
  else:raise ValueError('unsupported create')
  need(name not in self.owned[kind],'duplicate create')
  old=self.inspect(kind,name);need(old.returncode!=0 and re.search(r'no such|not found',old.stderr,re.I),'name already exists or inspect failed')
  self.owned[kind][name]=name
  p=cmd([kind,*command])
  if not p.returncode:
   ident=p.stdout.strip();need(re.fullmatch(r'[0-9a-f]{64}',ident),'invalid engine id');self.owned[kind][name]=ident
   proof=self.verify(kind,name);rows=json.loads(proof.stdout);self.check_actual(kind,name,rows[0]);atomic(ROOT/'receipts'/(name+'.inspect.json'),rows)
  return reply(p)
 def check_actual(self,kind,name,row):
  if kind=='network':
   need(row['Internal'] and row['Driver']=='bridge' and not row['Containers'] and row['IPAM']['Config'][0]['Subnet'] in POOL,'actual bridge differs')
  else:
   role=role_for(name);cfg=ROLE[role];hc=row['HostConfig'];mount=[x for x in row['Mounts'] if x['Type']=='bind']
   need(row['Image']==IMAGES[cfg['kind']] and row['Config']['User']==f"{cfg['uid']}:{cfg['uid']}" and hc['ReadonlyRootfs'] and not hc['Privileged'] and not hc['PortBindings'] and hc['IpcMode']=='none' and 'ALL' in hc['CapDrop'] and hc['Memory']==192*1024*1024 and hc['PidsLimit']==48,'unsafe role inspect')
   need(len(mount)==1 and not mount[0]['RW'] and mount[0]['Destination']=='/app' and host_path_matches(mount[0]['Source'],INSTALL/name/role,ENGINE['platform']),'actual role mount differs')
   if role in ('n772','n365'):self.identify('network',hc['NetworkMode'])
   else:need(hc['NetworkMode']=='none','unexpected role network')
 def gate(self,d):
  need(plain(d) and not any(x.name in ('result.json','result.tmp') or x.name.startswith(('out-','err-')) for x in d.iterdir()),'pre-existing response')
 def request(self,args):
  need(type(args) is list and all(type(x) is str and len(x)<4096 for x in args))
  if len(args)==3 and args[:2]==['image','inspect'] and args[2] in IMAGES.values():return reply(cmd(args))
  if len(args)==8 and args[:4]==['ps','--all','--no-trunc','--filter'] and args[5:]==['--format','{{.ID}}']:
   raise ValueError('malformed ps filter')
  if len(args)==7 and args[:4]==['ps','--all','--no-trunc','--filter'] and args[5:]==['--format','{{.ID}}']:
   label=args[4];need(label.startswith('label=bench.f03='));name=self.identify('container',label[len('label=bench.f03='):])
   self.verify('container',name,True)
   return reply(cmd([*args[:5],'--filter','label='+OWNER+'='+TOKEN,*args[5:]]))
  if len(args)==6 and args[:3]==['network','ls','--filter'] and args[4:]==['--format','{{.ID}}']:
   label=args[3];need(label.startswith('label=bench.f03.link='));name=self.identify('network',label[len('label=bench.f03.link='):]);self.verify('network',name,True)
   return reply(cmd([*args[:4],'--filter','label='+OWNER+'='+TOKEN,*args[4:]]))
  if len(args)==4 and args[:3]==['stop','--time','2']:
   name=self.identify('container',args[3]);self.verify('container',name)
   return reply(cmd(['container','stop','--time','2',self.owned['container'][name]]))
  need(len(args)>=2 and args[0] in ('container','network'));kind,op,*tail=args
  if op=='create':return self.create(kind,[op,*tail])
  if op=='inspect':
   need(len(tail)==1);name=self.identify(kind,tail[0]);return reply(self.verify(kind,name,True))
  if op=='rm':
   need(kind=='network' and len(tail)==1);name=self.identify(kind,tail[0]);self.verify(kind,name)
   return reply(cmd(['network','rm',self.owned[kind][name]]))
  raise ValueError('unsupported operation')
 def start(self,args,d):
  need(len(args)==5 and args[:4]==['container','start','--attach','--interactive']);name=self.identify('container',args[4]);self.verify('container',name)
  need(name not in self.started,'duplicate role start');self.started.add(name)
  decision=actor_admission(lambda:len(self.pending))
  atomic(ROOT/'receipts'/(name+'.admission.json'),decision)
  need(decision['allowed'],'actor start admission denied: insufficient reserved host memory')
  with self.lock:self.pending.add(name)
  ident=self.owned['container'][name];need(re.fullmatch('[0-9a-f]{64}',ident),'missing exact engine ID')
  p=subprocess.Popen([*command_prefix(ENGINE,CFG),'container','start','--attach','--interactive',ident],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=command_env(),**spawn_flags())
  failures=[]
  def writer():
   n=0
   try:
    while p.poll() is None:
     f=d/f'in-{n:08d}.bin'; eof=d/'eof'
     if f.exists():
      try:
       need(plain(f) and f.stat().st_size<=1048576)
       before=f.stat();b=f.read_bytes();after=f.stat();need(before.st_size==len(b)==after.st_size and before.st_mtime_ns==after.st_mtime_ns,'unstable stream input')
       if not b.endswith(b'\n'):time.sleep(.02);continue
      except (FileNotFoundError,PermissionError):
       time.sleep(.02);continue
      need(len(b)<=1048576);json.loads(b)
      p.stdin.write(b);p.stdin.flush()
      print('SENT',name,n,hashlib.sha256(b).hexdigest(),flush=True)
      n+=1
     elif eof.exists() or eof.is_symlink():need(plain(eof) and eof.stat().st_size==0,'unsafe EOF');p.stdin.close();return
     else:time.sleep(.02)
   except (OSError,ValueError) as exc:failures.append(str(exc));p.kill()
  def reader(stream,prefix):
   try:
    for i,b in enumerate(iter(stream.readline,b'')):
     need(len(b)<=1048576)
     if prefix=='out' and i==0:
      self.check_actual('container',name,json.loads(self.verify('container',name).stdout)[0])
      with self.lock:self.pending.discard(name)
     raw_atomic(d/f'{prefix}-{i:08d}.bin',b)
    raw_atomic(d/(prefix+'-done'),b'')
   except Exception as exc:failures.append(str(exc));p.kill()
  ts=[threading.Thread(target=writer,daemon=True),threading.Thread(target=reader,args=(p.stdout,'out'),daemon=True),threading.Thread(target=reader,args=(p.stderr,'err'),daemon=True)]
  for t in ts:t.start()
  self.streams.append((p,ts,d))
  def wait():
   rc=p.wait()
   with self.lock:self.pending.discard(name)
   for t in ts[1:]:t.join()
   atomic(d/'result.json',{'code':rc if not failures else 125,'err':';'.join(failures)})
  threading.Thread(target=wait,daemon=True).start()
 def cleanup(self):
  failures=[]
  for kind in ('container','network'):
   for name in self.owned[kind]:
    try:
     p=self.verify(kind,name,True)
     if not p.returncode:checked(cmd([kind,'rm',*(['--force'] if kind=='container' else []),self.owned[kind][name]]))
     need(self.verify(kind,name,True).returncode!=0)
    except Exception as e: failures.append({'kind':kind,'name':name,'error':str(e)});print('OWNED CLEANUP FAILURE',kind,name,e,flush=True)
  remaining=[]
  for kind in ('container','network'):
   a=cmd([kind,'ls',*(['-a'] if kind=='container' else []),'--no-trunc','--filter','label='+OWNER+'='+TOKEN,'--format','{{.ID}}'])
   if a.returncode:failures.append(a.stderr)
   elif a.stdout.strip():remaining.append(a.stdout.strip())
  atomic(ROOT/'receipts'/'cleanup.json',{'status':'PASS' if not failures and not remaining else 'FAIL','errors':failures,'remaining':remaining,'owned':self.owned})
  need(not failures and not remaining,'owned cleanup incomplete')
if __name__=='__main__':
 need(len(sys.argv)==4,'bridge private repo required');ENGINE=verify_engine(json.loads((ROOT/'engine.json').read_bytes()));need(not ROOT.is_relative_to(BRIDGE) and not BRIDGE.is_relative_to(ROOT),'private bridge separation')
 CFG.mkdir();(CFG/'config.json').write_text('{}',encoding='ascii');(ROOT/'receipts').mkdir();INSTALL.mkdir()
 need(BRIDGE.is_dir() and plain(BRIDGE) and plain(BRIDGE/'requests') and plain(BRIDGE/'sealed'))
 c=Control();seen=set()
 try:
  while not (BRIDGE/'STOP').exists():
   for d in (BRIDGE/'requests').iterdir():
    if not d.is_dir() or not plain(d) or d.name in seen or not re.fullmatch(HEX,d.name) or not (d/'request.json').exists():continue
    seen.add(d.name)
    try:
     c.gate(d);request=d/'request.json';need(plain(request) and request.stat().st_size<=1048576);a=json.loads(request.read_bytes())
     if a[:2]==['container','start']:c.start(a,d)
     else:atomic(d/'result.json',c.request(a))
    except Exception as e:
     if not (d/'result.json').exists() and not (d/'result.json').is_symlink():atomic(d/'result.json',{'code':125,'out':'','err':str(e)})
   time.sleep(.025)
 finally:c.cleanup()
