"""F02 isolated supervisor: admitted local images, no network/socket, guarded memory."""
import ctypes,pathlib,subprocess,os,sys,time,json,uuid,hashlib,shutil,re
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from local_engine import discover_engine,command_prefix,command_env,spawn_flags,free_gib as free,canonical_host_path
from admission import finance_env
ROOT=Path(__file__).resolve().parent
run=Path(os.environ['BENCH_RUN_PARENT'])/('finance-'+uuid.uuid4().hex[:12]); run.mkdir()
(run/'bridge').mkdir()
for d in ('requests','sealed'): (run/'bridge'/d).mkdir()
config=run/'supervisor-config';config.mkdir();(config/'config.json').write_text('{}')
lock=json.loads((ROOT/'source-lock.json').read_bytes())
for rel,pin in lock['files'].items():assert hashlib.sha256(((ROOT.parent if rel in ('local_engine.py','runtime_preflight.py') else ROOT)/rel).read_bytes()).hexdigest()==pin
source=run/'source';source.mkdir()
for rel in ('overlay','docker-proxy.py','run-linux-f02.py','runtime_preflight.py','source-lock.json'):
 src=(ROOT.parent/rel if rel=="runtime_preflight.py" else ROOT/rel);dst=source/rel
 if src.is_dir():
  assert all(not x.is_symlink() and not x.is_junction() and x.resolve()==x for x in src.rglob('*'))
  shutil.copytree(src,dst)
 else:shutil.copyfile(src,dst)
for rel,pin in lock['files'].items():
 if rel not in ('host-controller.py','supervise.py','local_engine.py'):assert hashlib.sha256((source/rel).read_bytes()).hexdigest()==pin
name='qz-f02-linux-'+run.name; vol=name+'-work'; label='org.crypto-discovery-bench.finance.runner';actor_label='org.crypto-discovery-bench.finance.actor';token=run.name
img=os.environ["BENCH_RUNTIME_IMAGE"]
def cmd(*a): return subprocess.run([*prefix,*a],capture_output=True,text=True,encoding='utf8',timeout=30,env=command_env(),**spawn_flags())
def ok(p):
 if p.returncode:raise ValueError(p.stderr[-1500:])
 return p.stdout
def own(kind,n):
 p=cmd(kind,'inspect',n)
 if p.returncode:
  if re.search(r'no such|not found',p.stderr,re.I):return False
  raise RuntimeError('inspection failed')
 row=json.loads(p.stdout)[0]; labels=row['Config']['Labels'] if kind=='container' else row['Labels']
 assert labels.get(label)==token and row['Name'].lstrip('/')==n
 return row['Id'] if kind=='container' else True
def scoped_final_inventory(call,runner_label,actor_label,session,evidence_volume):
 result={}
 for owner in (runner_label,actor_label):
  match=['--filter','label='+owner+'='+session]
  result[owner]={
   'containers':ok(call('ps','-aq','--no-trunc',*match)).split(),
   'networks':ok(call('network','ls','-q','--no-trunc',*match)).split(),
   'volumes':ok(call('volume','ls','-q',*match)).split()}
 expected={runner_label:{'containers':[],'networks':[],'volumes':[evidence_volume]},
           actor_label:{'containers':[],'networks':[],'volumes':[]}}
 if result!=expected:raise ValueError('unexpected owned resources after final cleanup')
 return result
state={'run':name,'volume':vol,'image':img,'status':'INCOMPLETE','initial_free_gib':free()}
print('initial',state,flush=True)
if state['initial_free_gib']<(float(os.environ["BENCH_RESERVE_GIB"])+0.9):raise RuntimeError('initial memory budget insufficient; no engine writes')
engine=discover_engine()
with (run/'engine.json').open('x',encoding='utf8') as f:json.dump(engine,f,indent=2)
prefix=command_prefix(engine,config)
host_platform=engine['platform']
for q in (run,run/'bridge',source):canonical_host_path(q)
hostlog=(run/'host-controller.log').open('wb')
log=(run/'runtime.log').open('wb'); host=None;worker=None
try:
 assert not own('container',name) and not own('volume',vol)
 assert ok(cmd('volume','create','--label',label+'='+token,vol)).strip()==vol
 assert own('volume',vol)
 host=subprocess.Popen([sys.executable,'-I','-B',str(ROOT/'host-controller.py'),str(run)],stdout=hostlog,stderr=hostlog,env=finance_env(),**spawn_flags())
 args=['run','--name',name,'--label',label+'='+token,'--pull=never','--network','none','--platform','linux/amd64','--memory=900m','--cpus=1.0','--pids-limit=256','--cap-drop=ALL','--security-opt=no-new-privileges=true','--mount',f'type=volume,src={vol},dst=/work','--mount',f'type=bind,src={source},dst=/pilot,readonly','--mount',f"type=bind,src={run/'bridge'},dst=/bridge",'--env','BENCH_HOST_ROOT='+str(run),'--env','BENCH_HOST_PLATFORM='+host_platform,*sum((["--env", key+"="+os.environ[key]] for key in ("BENCH_NODE_IMAGE","BENCH_PYTHON_IMAGE","BENCH_MANIFEST_SHA256") if key in os.environ), []),'--entrypoint','/usr/local/bin/python3',img,'-I','-B','-X','utf8','/pilot/run-linux-f02.py']
 worker=subprocess.Popen([*prefix,*args],stdout=log,stderr=log,env=command_env(),**spawn_flags())
 minima=state['initial_free_gib']; count=0
 while worker.poll() is None:
  v=free();minima=min(v,minima)
  if count%10==0: print('free GiB',round(v,2),'min',round(minima,2),'host active',host.poll() is None,flush=True)
  count+=1
  if v<float(os.environ["BENCH_RESERVE_GIB"]) or host.poll() is not None:
   state['guard']='host memory floor or controller stopped';state['guard_free_gib']=v
   if (ident:=own('container',name)):cmd('container','stop','--time','2',ident)
   break
  time.sleep(1)
 if worker.poll() is None:worker.wait(timeout=20)
 state.update(returncode=worker.returncode,min_free_gib=minima)
 runtime=run/'bridge'/'runtime-receipt.json'
 if runtime.is_file() and runtime.resolve()==runtime and not runtime.is_symlink() and not runtime.is_junction():
  data=runtime.read_bytes();assert len(data)<65536
  with (run/'runtime-receipt.json').open('xb') as f:f.write(data)
  rt=json.loads(data);steps=rt.get('steps',[]);windows=[(x['window'],x['level']) for x in steps if isinstance(x,dict)]
  observed=(run/'runtime.log').read_text(encoding='utf8',errors='replace').rstrip('\r\n').splitlines()
  if worker.returncode==0 and rt['status']=='PASS' and [x for x in steps if isinstance(x,str)]==['READY F02 1','READY F02 2','VERIFIED F02','INDEPENDENT VERIFY F02','4 WINDOW READBACKS'] and windows==[(1,'technical'),(1,'forms'),(2,'technical'),(2,'forms')] and observed==['READY F02 1','READY F02 2','VERIFIED F02','VERIFIED F02']:state['status']='PASS'
finally:
 if (ident:=own('container',name)):
  try:cmd('container','stop','--time','2',ident)
  except Exception:pass
 with (run/'STOP').open('xb'):pass
 if host:
  try:state['host_returncode']=host.wait(timeout=120)
  except subprocess.TimeoutExpired:state['host_cleanup']='UNCONFIRMED';raise
 if (ident:=own('container',name)):ok(cmd('container','rm',ident))
 assert not own('container',name)
 # Retain uniquely labeled evidence volume; never prune. No running resources retained.
 state['evidence_volume_retained']=own('volume',vol)
 cleanup=run/'cleanup-receipt.json'
 state['role_cleanup']=json.loads(cleanup.read_bytes()) if cleanup.exists() else {'status':'UNCONFIRMED'}
 if state['role_cleanup']['status']!='PASS' or state.get('host_returncode')!=0:state['status']='FAIL'
 try:state['scoped_final_inventory']=scoped_final_inventory(cmd,label,actor_label,token,vol)
 except Exception as exc:state['scoped_final_inventory_error']=str(exc);state['status']='FAIL'
 state['finished_at']=time.time()
 (run/'supervisor-receipt.json').write_text(json.dumps(state,indent=2),encoding='utf8')
 print('RECEIPT',state,'dir',run,flush=True)
 hostlog.close();log.close()

if state['status']!='PASS':raise SystemExit(1)
