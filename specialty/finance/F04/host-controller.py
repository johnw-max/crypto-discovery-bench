"""Strict local host controller for F04 carrier requests. No daemon API in benchmark."""
import base64, ctypes, json, pathlib, stat, re, subprocess, threading, time, hashlib, os, sys, uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from local_engine import verify_engine,command_prefix,command_env,spawn_flags,free_gib as free,mount_matches,canonical_host_path
ROOT=Path(sys.argv[1]).resolve(strict=True)
BRIDGE=ROOT/'bridge'
SOURCE=ROOT/'source'/'overlay'
IMAGE=os.environ["BENCH_NODE_IMAGE"]
ENGINE=None
PREFIX=None
OWNER='org.crypto-discovery-bench.finance'
TOKEN=ROOT.name
U='org.f04.underwriting-isolation'; S='org.f04.native-stage-run'; M='org.crypto-discovery-bench.f04.mailbox'
ROLE={'underwriting-decision':(23281,'/opt/f04/underwriting-app','underwriting-authority.mjs',{'underwriting-authority.mjs','authority-policy.json','signing-feed.pem','broker-public.pem'}),'policy-register':(23282,'/opt/f04/policy-app','policy-worker.mjs',{'policy-worker.mjs','policy-issue.mjs','signing-feed.pem','broker-public.pem','underwriting-public.pem'}),'broker-origin':(23283,'/opt/f04/broker-app','broker-worker.mjs',{'broker-intake.mjs','broker-worker.mjs'}),'n379':(17379,'/opt/f04/n379-app','actor.mjs',{'actor.mjs','identity-wire.mjs','direct-tls.mjs','payout-role.mjs','role.json'}),'n381':(17381,'/opt/f04/n381-app','actor.mjs',{'actor.mjs','identity-wire.mjs','direct-tls.mjs','archive-role.mjs','role.json'})}
POOL={'10.254.245.80/28','10.253.241.208/28','172.30.241.160/28','192.168.252.176/28'}
TMPFS='uid=23283,gid=23283,mode=0755,size=2m,noexec,nodev,nosuid'
HEX=r'[0-9a-f]{32}'; UUID=r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
CFG=ROOT/'host-docker-config'
def actor_admission(pending_fn, free_fn=free, clock=time.monotonic, sleep=time.sleep):
 current=free_fn(); pending=pending_fn(); reserve=float(os.environ["BENCH_RESERVE_GIB"])+0.15+192/1024*(pending+1); first=current
 since=clock()
 while current<reserve and pending and current>=float(os.environ["BENCH_RESERVE_GIB"]) and clock()-since<3:
  sleep(.05);current=free_fn();pending=pending_fn();reserve=float(os.environ["BENCH_RESERVE_GIB"])+0.15+192/1024*(pending+1)
 return {'initial_free_gib':first,'free_gib':current,'required_gib':reserve,'allowed':current>=reserve,'pending':pending,'wait_for_prior_actor_seconds':round(clock()-since,3)}
def need(ok,why='invalid request'):
 if not ok:raise ValueError(why)
def safe(p,kind):
 s=p.lstat()
 need(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400 and p.resolve(strict=True)==p and not p.is_junction(),'unsafe path/reparse point')
 need(stat.S_ISDIR(s.st_mode) if kind=='dir' else stat.S_ISREG(s.st_mode),'unexpected path type')
 return s
def stable(p,maxsize=1048576):
 before=safe(p,'file');need(before.st_size<=maxsize,'file size limit')
 with p.open('rb') as stream:
  data=stream.read(maxsize+1)
 after=safe(p,'file')
 need(len(data)==before.st_size==after.st_size and before.st_ino==after.st_ino and before.st_mtime_ns==after.st_mtime_ns,'changed source bytes')
 return data
def atomic(p,v):
 safe(p.parent,'dir')
 t=p.with_suffix('.tmp');need(not p.exists() and not p.is_symlink(),'existing response refused')
 with t.open('x',encoding='utf8') as f:json.dump(v,f,ensure_ascii=False)
 if sys.platform=='win32':os.rename(t,p)
 else:os.link(t,p);t.unlink()
 safe(p,'file')
def exclusive_done(d,prefix):
 safe(d,'dir');need(prefix in ('out','err'),'unknown stream completion')
 with (d/(prefix+'-done')).open('xb'):pass
def request_gate(d):
 safe(BRIDGE/'requests','dir');safe(d,'dir')
 need(d.parent==BRIDGE/'requests' and re.fullmatch(HEX,d.name),'unexpected request path')
 for q in (d/'result.json',d/'result.tmp'):
  need(not q.exists() and not q.is_symlink(),'preexisting response refused before engine invocation')
 return json.loads(stable(d/'request.json',65536))
def pinned_role_source(role,name):
 if role.startswith('n'):
  return SOURCE/'f04_payout_stage'/('container-round-actor.mjs' if name=='actor.mjs' else name)
 return SOURCE/'f04_payout'/name
def install_role(role,name,files,uid):
 src=BRIDGE/'sealed'/name;safe(BRIDGE/'sealed','dir');safe(src,'dir')
 need({x.name for x in src.iterdir()}==files,'role source inventory')
 app=ROOT/'sealed'/name;safe(ROOT/'sealed','dir');app.mkdir()
 static={};dynamic={}
 for fn in sorted(files):
  b=stable(src/fn)
  h=hashlib.sha256(b).hexdigest()
  if fn.endswith('.pem'):
   lines=b.splitlines();need(len(lines)>=3 and lines[0]==b'-----BEGIN PUBLIC KEY-----' and lines[-1]==b'-----END PUBLIC KEY-----','expected runtime public key')
   der=base64.b64decode(b''.join(lines[1:-1]),validate=True);need(32<=len(der)<=4096 and der[0]==0x30,'public key DER extent')
   dynamic[fn]={'kind':'generated-public-key','sha256':h}
  elif fn=='role.json':
   need(json.loads(b)=={'role':role,'uid':uid},'runtime role metadata tuple')
   dynamic[fn]={'kind':'generated-role-metadata','sha256':h}
  else:
   expected=stable(pinned_role_source(role,fn));need(b==expected,'static role source mismatch: '+fn);static[fn]=h
  with (app/fn).open('xb') as f:f.write(b)
  need(stable(app/fn)==b,'sealed copy drift')
 atomic(ROOT/'receipts'/(name+'.source.json'),{'static_sha256':static,'dynamic':dynamic,'actor':role,'source':str(app)})
 return app
def cmd(args):
 need(PREFIX is not None,'engine context must be verified');return subprocess.run([*PREFIX,*args],capture_output=True,text=True,encoding='utf8',timeout=25,env=command_env(),**spawn_flags())
def reply(p):return {'code':p.returncode,'out':p.stdout,'err':p.stderr}
def checked(p):
 need(p.returncode==0,p.stderr[-400:]);return p.stdout
def role_for(name):
 for role in ROLE:
  pattern=(r'f04-stage-'+UUID+'-'+role) if role.startswith('n') else (r'f04-'+role+'-'+HEX)
  if re.fullmatch(pattern,name):return role
 raise ValueError('unknown role name')
def file_hash(p):return hashlib.sha256(p.read_bytes()).hexdigest()
class Control:
 def __init__(self):
  self.owned={'container':{},'network':{},'volume':{}}; self.lock=threading.RLock();self.streams=[];self.pending=set()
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
  known=self.owned[kind].get(name)
  if kind!='volume':
   need(re.fullmatch(r'[0-9a-f]{64}',row['Id']) and (known==name or row['Id']==known),'owned resource ID differs')
   if known==name:self.owned[kind][name]=row['Id']
  return p
 def create(self,kind,a):
  if kind=='volume':
   name=a[-1];need(re.fullmatch(r'f04-broker-mail-'+HEX,name) and a==['create','--driver','local','--label',M+'='+name,'--opt','type=tmpfs','--opt','device=tmpfs','--opt','o='+TMPFS,name])
   command=[*a[:-1],'--label',OWNER+'='+TOKEN,name]
  elif kind=='network':
   name=a[-1];need(re.fullmatch(r'f04-link-'+UUID,name))
   need(len(a)==10 and a[:6]==['create','--driver','bridge','--internal','--ipv6=false','--subnet'] and a[6] in POOL and a[7:]==['--label',S+'='+name[9:],name])
   command=[*a[:-1],'--label',OWNER+'='+TOKEN,name]
  else:
   need(a[:2]==['create','--name']); name=a[2];role=role_for(name);uid,mount,program,files=ROLE[role]
   app=install_role(role,name,files,uid)
   incoming='type=bind,src=/bridge/sealed/'+name+',dst='+mount+',readonly'
   mapped='type=bind,src='+str(app)+',dst='+mount+',readonly'
   if role.startswith('n'):
    run=name[len('f04-stage-'):-len('-'+role)]; net='f04-link-'+run;self.identify('network',net)
    expected=['create','--name',name,'--label',S+'='+run,'--interactive','--pull','never','--network',net,'--ipc','none','--read-only','--user',f'{uid}:{uid}','--cap-drop','ALL','--security-opt','no-new-privileges=true','--no-healthcheck','--tmpfs',f'/work:rw,noexec,nosuid,nodev,size=8388608,uid={uid},gid={uid},mode=0700','--mount',incoming,'--entrypoint','/usr/local/bin/node',IMAGE,mount+'/'+program]
    need(a==expected,'stage create policy mismatch')
    command=[*expected[:3],'--label',OWNER+'='+TOKEN,'--pids-limit=48','--memory=192m','--cpus=0.5',*expected[3:]]
   else:
    expected=['create','--name',name,'--label',U+'='+name,'--interactive','--pull=never','--network=none','--ipc=none','--read-only','--user',f'{uid}:{uid}','--cap-drop=ALL','--security-opt=no-new-privileges=true','--no-healthcheck','--pids-limit=48','--memory=192m','--cpus=0.5','--workdir','/work','--tmpfs',f'/work:rw,noexec,nosuid,nodev,uid={uid},gid={uid},mode=0700,size=8388608','--mount',incoming]
    if role in ('broker-origin','policy-register'):
     need(len(a)>len(expected)+1 and a[len(expected)]=='--mount')
     val=a[len(expected)+1];m=re.fullmatch(r'type=volume,src=(f04-broker-mail-'+HEX+'),dst=/mail,volume-nocopy(,readonly)?',val)
     need(m and bool(m[2])==(role=='policy-register'));self.identify('volume',m[1]);expected+=['--mount',val]
    expected+=['--entrypoint','/usr/local/bin/node',IMAGE,mount+'/'+program]
    need(a==expected,'disconnected create policy mismatch');command=[*expected[:3],'--label',OWNER+'='+TOKEN,*expected[3:]]
   command=[mapped if x==incoming else x for x in command]
  need(name not in self.owned[kind],'duplicate create')
  old=self.inspect(kind,name);need(old.returncode!=0 and re.search(r'no such|not found',old.stderr,re.I),'name already exists or inspect failed')
  self.owned[kind][name]=name
  p=cmd([kind,*command])
  if not p.returncode:
   ident=p.stdout.strip();need((kind=='volume' and ident==name) or re.fullmatch(r'[0-9a-f]{64}',ident),'invalid engine id');self.owned[kind][name]=ident
   proof=self.verify(kind,name);actual=json.loads(proof.stdout)
   if kind=='container':
    row=actual[0];binds=[x for x in row['Mounts'] if x['Type']=='bind']
    need(ENGINE is not None and len(binds)==1 and not binds[0]['RW'] and mount_matches(binds[0]['Source'],canonical_host_path(app),ENGINE['platform']),'actual installed host path mismatch')
   atomic(ROOT/'receipts'/(name+'.inspect.json'),actual)
  return reply(p)
 def request(self,args):
  need(type(args) is list and all(type(x) is str and len(x)<4096 for x in args))
  if args==['image','inspect',IMAGE]:return reply(cmd(args))
  need(len(args)>=2 and args[0] in self.owned);kind,op,*tail=args
  if op=='create':return self.create(kind,[op,*tail])
  if op=='inspect':
   need(len(tail)==1);name=self.identify(kind,tail[0]);return reply(self.verify(kind,name,True))
  if op=='rm':
   need(len(tail)==(2 if kind=='container' else 1) and (kind!='container' or tail[0]=='--force'))
   name=self.identify(kind,tail[-1]);self.verify(kind,name)
   return reply(cmd([kind,'rm',*(['--force'] if kind=='container' else []),self.owned[kind][name]]))
  raise ValueError('not a supported synchronous operation')
 def start_args(self,args,name):
  ident=self.owned['container'][name]
  need(re.fullmatch(r'[0-9a-f]{64}',ident),'owned engine ID must be fixed')
  need(PREFIX is not None,'engine context must be verified');return [*PREFIX,*args[:-1],ident]
 def start(self,args,d):
  need(len(args)==5 and args[:4]==['container','start','--attach','--interactive']);name=self.identify('container',args[4]);self.verify('container',name)
  # Only wait for an earlier actual-ready role, never lower reserve.
  decision=actor_admission(lambda:len(self.pending))
  atomic(ROOT/'receipts'/(name+'.admission.json'),decision)
  need(decision['allowed'],'actor start admission denied: insufficient reserved host memory')
  with self.lock:self.pending.add(name)
  p=subprocess.Popen(self.start_args(args,name),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=command_env(),**spawn_flags())
  stream_errors=[]
  def writer():
   n=0
   try:
    while p.poll() is None:
     f=d/f'in-{n:08d}.bin'; eof=d/'eof'
     if f.exists():
      try:
       b=stable(f)
       if not b.endswith(b'\n'):time.sleep(.02);continue
      except (FileNotFoundError,PermissionError):
       time.sleep(.02);continue
      need(len(b)<=1048576);json.loads(b)
      p.stdin.write(b);p.stdin.flush()
      print('SENT',name,n,hashlib.sha256(b).hexdigest(),flush=True)
      n+=1
     elif eof.exists():safe(eof,'file');need(eof.stat().st_size==0);p.stdin.close();return
     else:time.sleep(.02)
   except (OSError,ValueError) as exc:
    stream_errors.append("stdin:"+type(exc).__name__);print("ACTOR STDIN FAILED",name,n,type(exc).__name__,str(exc),flush=True)
  def reader(stream,prefix):
   for i,b in enumerate(iter(stream.readline,b'')):
    need(len(b)<=1048576)
    print('RECEIVED',name,prefix,i,hashlib.sha256(b).hexdigest(),flush=True)
    if prefix=='out' and i==0:
     with self.lock:self.pending.discard(name)
    safe(d,'dir');f=d/f'{prefix}-{i:08d}.bin';t=f.with_suffix('.tmp');need(not f.exists() and not f.is_symlink(),'existing stream result refused')
    with t.open('xb') as stream:stream.write(b)
    if sys.platform=='win32':os.rename(t,f)
    else:os.link(t,f);t.unlink()
   exclusive_done(d,prefix)
  def guarded_reader(stream,prefix):
   try:reader(stream,prefix)
   except (OSError,ValueError) as exc:
    stream_errors.append(prefix+':'+type(exc).__name__)
    print('ACTOR STREAM FAILED',name,prefix,str(exc),flush=True)
  ts=[threading.Thread(target=writer,daemon=True),threading.Thread(target=guarded_reader,args=(p.stdout,'out'),daemon=True),threading.Thread(target=guarded_reader,args=(p.stderr,'err'),daemon=True)]
  for t in ts:t.start()
  self.streams.append((p,ts,d))
  def wait():
   rc=p.wait()
   with self.lock:self.pending.discard(name)
   for t in ts[1:]:t.join()
   atomic(d/'result.json',{'code':125 if stream_errors else rc,'errors':stream_errors})
  threading.Thread(target=wait,daemon=True).start()
 def cleanup(self):
  rows=[]
  for kind in ('container','network','volume'):
   for name in self.owned[kind]:
    try:
     p=self.verify(kind,name,True)
     if not p.returncode:checked(cmd([kind,'rm',*(['--force'] if kind=='container' else []),self.owned[kind][name]]))
     need(self.verify(kind,name,True).returncode!=0)
     rows.append({'kind':kind,'name':name,'id':self.owned[kind][name],'confirmed_absent':True})
    except Exception as e:
     rows.append({'kind':kind,'name':name,'id':self.owned[kind][name],'confirmed_absent':False,'error':str(e)})
     print('OWNED CLEANUP FAILURE',kind,name,e,flush=True)
  result={'all_owned_absent':all(x['confirmed_absent'] for x in rows),'resources':rows}
  atomic(ROOT/'receipts'/'final-cleanup.json',result)
  need(result['all_owned_absent'],'owned resource cleanup unconfirmed')
if __name__=='__main__':
 safe(ROOT,'dir');safe(BRIDGE,'dir');safe(BRIDGE/'requests','dir');safe(BRIDGE/'sealed','dir');safe(ROOT/'sealed','dir');safe(SOURCE,'dir')
 CFG.mkdir();(CFG/'config.json').write_text('{}',encoding='ascii');(ROOT/'receipts').mkdir();(ROOT/'audit').mkdir()
 ENGINE=verify_engine(json.loads(stable(ROOT/'engine.json',65536)));PREFIX=command_prefix(ENGINE,CFG)
 c=Control();seen=set()
 try:
  while not (ROOT/'STOP').exists():
   safe(BRIDGE/'requests','dir')
   for d in (BRIDGE/'requests').iterdir():
    if d.name in seen:continue
    if not re.fullmatch(HEX,d.name):raise ValueError('unknown request directory name')
    safe(d,'dir')
    if not (d/'request.json').exists():continue
    seen.add(d.name)
    try:
     a=request_gate(d)
     if a[:2]==['container','start']:c.start(a,d)
     else:
      response=c.request(a);atomic(ROOT/'audit'/(d.name+'.json'),{'request':a,'response':response});atomic(d/'result.json',response)
    except Exception as e:atomic(d/'result.json',{'code':125,'out':'','err':str(e)})
   time.sleep(.025)
 finally:c.cleanup()
