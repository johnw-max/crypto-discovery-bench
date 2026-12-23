"""F04 isolated supervisor: admitted local images, no network/socket, guarded memory."""
import ctypes,pathlib,subprocess,os,sys,time,json,uuid,hashlib,shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from local_engine import discover_engine,command_prefix,command_env,spawn_flags,free_gib as free,canonical_host_path
from admission import finance_env
ROOT=Path(__file__).resolve().parent
run=Path(os.environ['BENCH_RUN_PARENT'])/('finance-'+uuid.uuid4().hex[:12]); run.mkdir()
bridge=run/'bridge';bridge.mkdir()
for d in ('requests','sealed'): (bridge/d).mkdir()
(run/'sealed').mkdir()
source=run/'source';source.mkdir()
manifest=json.loads((ROOT/'source-lock.json').read_bytes())['files']
inputs={n:h for n,h in manifest.items() if n.startswith('overlay/') or n in ('docker-proxy.py','run-linux-f04.py','runtime_preflight.py')}
for n,h in inputs.items():
 p=(ROOT.parent/n if n=="runtime_preflight.py" else ROOT/n)
 assert p.resolve(strict=True)==p and p.is_file() and not p.is_symlink() and not p.is_junction() and hashlib.sha256(p.read_bytes()).hexdigest()==h
 dest=source/n;dest.parent.mkdir(parents=True,exist_ok=True)
 with dest.open('xb') as f:f.write(p.read_bytes())
 assert hashlib.sha256(dest.read_bytes()).hexdigest()==h
assert {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_file()}==set(inputs)
config=run/'supervisor-config';config.mkdir();(config/'config.json').write_text('{}')
name='qz-f04-linux-'+run.name; vol=name+'-work'; label='org.crypto-discovery-bench.finance';token=run.name
img=os.environ["BENCH_RUNTIME_IMAGE"]
def cmd(*a): return subprocess.run([*prefix,*a],capture_output=True,text=True,encoding='utf8',timeout=30,env=command_env(),**spawn_flags())
def ok(p):
 if p.returncode:raise ValueError(p.stderr[-1500:])
 return p.stdout
def own(kind,n):
 p=cmd(kind,'inspect',n)
 if p.returncode:
  assert 'not found' in p.stderr.lower() or 'no such' in p.stderr.lower(),p.stderr[-500:]
  return False
 row=json.loads(p.stdout)[0]; labels=row['Config']['Labels'] if kind=='container' else row['Labels']
 assert labels.get(label)==token and row['Name'].lstrip('/')==n
 return row['Id'] if kind=='container' else True
state={'run':name,'volume':vol,'image':img,'status':'INCOMPLETE','initial_free_gib':free()}
print('initial',state,flush=True)
if state['initial_free_gib']<(float(os.environ["BENCH_RESERVE_GIB"])+0.9):raise RuntimeError('initial memory budget insufficient; no engine writes')
engine=discover_engine()
with (run/'engine.json').open('x',encoding='utf8') as f:json.dump(engine,f,indent=2)
prefix=command_prefix(engine,config)
host_platform={'Windows':'win32','Linux':'linux','Darwin':'darwin'}[engine['platform']]
for p in (run,bridge,source):canonical_host_path(p)
state['engine']={'platform':engine['platform'],'daemon_os':engine['daemon_os'],'daemon_arch':engine['daemon_arch'],'selected_via':engine['selected_via']}

hostlog=(run/'host-controller.log').open('wb')
log=(run/'runtime.log').open('wb'); host=None;worker=None
try:
 assert not own('container',name) and not own('volume',vol)
 assert ok(cmd('volume','create','--label',label+'='+token,vol)).strip()==vol
 assert own('volume',vol)
 host=subprocess.Popen([sys.executable,'-I','-B',str(ROOT/'host-controller.py'),str(run)],stdout=hostlog,stderr=hostlog,env=finance_env(),**spawn_flags())
 args=['run','--name',name,'--label',label+'='+token,'--pull=never','--network','none','--platform','linux/amd64','--memory=900m','--cpus=1.0','--pids-limit=256','--cap-drop=ALL','--security-opt=no-new-privileges=true','--mount',f'type=volume,src={vol},dst=/work','--mount',f'type=bind,src={source},dst=/pilot,readonly','--mount',f'type=bind,src={bridge},dst=/bridge','--env','BENCH_HOST_ROOT='+str(run),'--env','BENCH_HOST_PLATFORM='+host_platform,*sum((["--env", key+"="+os.environ[key]] for key in ("BENCH_NODE_IMAGE","BENCH_PYTHON_IMAGE","BENCH_MANIFEST_SHA256") if key in os.environ), []),'--entrypoint','/usr/local/bin/python3',img,'-I','-B','-X','utf8','/pilot/run-linux-f04.py']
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
 runtime=bridge/'runtime-receipt.json'
 if runtime.is_file() and runtime.resolve()==runtime and not runtime.is_symlink() and not runtime.is_junction():
  data=runtime.read_bytes();assert len(data)<65536
  with (run/'runtime-receipt.json').open('xb') as f:f.write(data)
  state['runtime_receipt_sha256']=hashlib.sha256(data).hexdigest()
  rt=json.loads(data)
  expected=['READY F04 1','READY F04 2','VERIFIED F04','INDEPENDENT VERIFY F04']
  steps=rt.get('steps',[])
  windows=[(x['window'],x['level']) for x in steps if isinstance(x,dict)]
  observed=(run/'runtime.log').read_text(encoding='utf8',errors='replace').rstrip('\r\n').splitlines()
  if worker.returncode==0 and rt['status']=='PASS' and [x for x in steps if isinstance(x,str)]==expected and windows==[(1,'technical'),(1,'forms'),(2,'technical'),(2,'forms')] and observed==['READY F04 1','READY F04 2','VERIFIED F04','VERIFIED F04']:state['runtime_status']='PASS'
finally:
 if (ident:=own('container',name)):
  try:cmd('container','stop','--time','2',ident)
  except Exception:pass
 with (run/'STOP').open('xb'):pass
 if host:
  try:
   rc=host.wait(timeout=120);state['host_returncode']=rc
   cleanup=run/'receipts'/'final-cleanup.json'
   if rc==0 and cleanup.is_file() and json.loads(cleanup.read_bytes()).get('all_owned_absent') is True:state['host_cleanup']='PASS'
   else:state['host_cleanup']='UNCONFIRMED'
  except subprocess.TimeoutExpired:state['host_cleanup']='UNCONFIRMED'
 else:state['host_cleanup']='NOT_STARTED'
 if (ident:=own('container',name)):ok(cmd('container','rm',ident))
 # Retain uniquely labeled evidence volume; never prune. No running resources retained.
 state['evidence_volume_retained']=own('volume',vol)
 # All final actual lists scoped to this unique label, no shared-resource inspection.
 try:
  containers=ok(cmd('ps','-a','--filter','label='+label+'='+token,'--format','{{.ID}}')).splitlines()
  networks=ok(cmd('network','ls','--filter','label='+label+'='+token,'--format','{{.ID}}')).splitlines()
  volumes=ok(cmd('volume','ls','--filter','label='+label+'='+token,'--format','{{.Name}}')).splitlines()
  state['actual_cleanup']={'containers':containers,'networks':networks,'volumes':volumes,'expected_evidence_volume':vol}
  if state.get('runtime_status')=='PASS' and state.get('host_cleanup')=='PASS' and not containers and not networks and volumes==[vol]:state['status']='PASS'
  else:state['status']='INCOMPLETE'
 except Exception as exc:
  state.update(status='INCOMPLETE',cleanup_error=str(exc))
 state['finished_at']=time.time()
 (run/'supervisor-receipt.json').write_text(json.dumps(state,indent=2),encoding='utf8')
 print('RECEIPT',state,'dir',run,flush=True)
 hostlog.close();log.close()
if state["status"]!="PASS":raise SystemExit(2)
