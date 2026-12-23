from pathlib import Path
import csv,json,shutil,contextlib,tempfile,sys,os,ssl
sys.path.insert(0,str(Path(__file__).resolve().parent))
from fleet import Pool,files,read,store,check,clean,ROOT
def csvlines(p):
 with p.open(encoding='utf-8-sig',newline='') as f:return list(csv.reader(f))
def write(p,rows):
 with p.open('x',encoding='utf8',newline='') as f:csv.writer(f,lineterminator='\n').writerows(rows)
def split(txt):return [x.strip() for x in txt.split(';') if x.strip()]
def unique(items):return ';'.join(dict.fromkeys(items))
def bind_rows(src,dest,flow,pool,base=False):
 cols,*items=csvlines(src)
 if base and 'Repositories' not in cols:
  cols.append('Repositories')
  for row in items:row.append('')
 for row in items:
  fields=dict(zip(cols,row));system=fields['Name']
  if 'Endpoints' in fields:
   eps=[next((s.address for s in pool.endpoints if x==s.role or (s.role+'.test'==x.split(':')[0] and s.name==s.role+'.test')),x) for x in split(fields['Endpoints'])]
   if pool.transport and system==flow['from']:eps.append(pool.transport.address)
   if pool.gateway and system==flow['to']:eps.append(pool.gateway.address)
   row[cols.index('Endpoints')]=unique(eps)
  if 'Repositories' in fields:
   current=split(fields['Repositories'])
   for role,field,key in [('publish','from','sender'),('receive','to','receiver')]:
    if flow[field]!=system:continue
    repo=flow['repositories'][role]
    original=flow[key]
    locator=original+':/apps/'+repo
    current=[locator if e.split('/')[-1]==repo else e for e in current]
    current.append(locator)
   row[cols.index('Repositories')]=unique(current)
 write(dest,[cols,*items])
def register(branch,estate,unit,live,pool,folder):
 flow=pool.flow
 src=estate if branch=='merchant' else unit
 bind_rows(src/'systems.csv',folder/'cmdb-export.csv',flow,pool,True)
 bind_rows(src/('locations.csv' if branch=='merchant' else 'amendment.csv'),folder/'amendment.csv',flow,pool)
 # Only the independent DNS material and the new local publisher name may be added.
 if branch=='current':
  names={name:pool.host(host).ip for name,host in csvlines(unit/'names.csv')[1:]}
 else:names={s.name:s.ip for s in pool.endpoints}
 if pool.transport:names[pool.transport.name]=pool.transport.ip
 if pool.gateway:names[pool.gateway.name]=pool.gateway.ip
 write(folder/'names.csv',[['name','address'],*sorted(names.items())])
 if branch=='merchant':shutil.copyfile(estate/'hardware.csv',folder/'hsm-keys.csv')
 else:
  keys=[['Device','Key ID','Algorithm','Key length','Use','Caller hosts','Public key fingerprint']]
  if (unit/'hardware.json').is_file():
   refs={v['ref']:live.crypto.keys[k]['public_key_sha256'] for k,v in live.spec['identities'].items() if v['ref']}
   for r in read(unit/'hardware.json'):
    callers=[x['node'] if 'node' in x else x['alias']+'.test' for x in r['callers']]
    keys.append([r['equipment'],r['slot'],r['algorithm'],r['bits'],r['purpose'],';'.join(callers),refs.get(r['key_ref'],'')])
  write(folder/'hsm-keys.csv',keys)
@contextlib.contextmanager
def launch_base(branch,tag,tool,estate,pool):
 path=ROOT/'estate'/branch
 sys.path.insert(0,str(path/'environment' if branch=='current' else path))
 if branch=='merchant':
  from estate import Estate
  estate.mkdir()
  with tempfile.TemporaryDirectory(dir=pool.root) as t:
   e=Estate(Path(t),estate,None,tool,clean(Path(t)));e.pool=pool
   try:
    e.start();e.register()
    yield e
   finally:e.stop()
 else:
  from lab import Environment
  e=Environment(tag,tool,estate);e.pool=pool
  with e.start():yield e
def step(branch,live,n):
 if branch!='merchant':return live.step(n)[0]
 if n==2:live.switch()
 ph=live.report/('r'+str(n));ph.mkdir()
 fresh={};targets=[]
 for key,s in live.live.items():
  if s.done:continue
  fresh[key]=s.check(live.secret/'authority.crt')
  targets.append(s.target)
 eligible=['blue','green','relay','desk','receipt','metro','transfer','spare','bridge','token'] if n==1 else ['blue','green','relay','desk','receipt','metro','review']
 for role in eligible:shutil.copytree(live.nodes/role,ph/'nodes'/role)
 shutil.copytree(ROOT/'estate/merchant/sources',ph/'sources')
 store(ph/'scope.json',dict(round=n,targets=targets,verified=fresh,file_nodes=eligible))
 return ph
def materialize(pool,stage,src,inst,output):
 # A volume not resampled persists; the file inventory for this tick is narrower.
 selected={}
 def mount(host,loc,source):
  root=pool.host(host).work
  target=root/loc
  if target.exists():
   backup=pool.root/'previous'/host/loc
   backup.parent.mkdir(exist_ok=True,parents=True)
   check(not backup.exists() and not target.is_symlink() and target.resolve().is_relative_to(root),'volume')
   target.rename(backup)
  if source.is_dir():shutil.copytree(source,target)
  else:target.mkdir();shutil.copyfile(source,target/source.name)
  selected.setdefault(host,[]).append(loc)
 for nd in (src/'nodes').iterdir():
  if not nd.is_dir():continue
  for item in nd.iterdir():
   if item.is_dir():mount(nd.name,item.name,item)
   else:mount(nd.name,'file-'+item.stem,item)
 for name,loc,source in pool.plant.mounts:mount(name,loc,source)
 spool=output/'nodes'
 for name,parts in selected.items():
  for part in parts:
   shutil.copytree(pool.host(name).work/part,spool/name/part)
 snapshots={}
 for node,h in pool.hosts.items():
  snapshots[node]={x.name:files(x) for x in h.work.iterdir() if x.is_dir() and x.name!='apps'}
 store(output/'volumes.json',dict(selected=selected,retained=snapshots))
 if (src/'sources').is_dir():shutil.copytree(src/'sources',output/'references')
 if (src/'notes.json').exists():shutil.copyfile(src/'notes.json',output/'notes.json')
def run(mode,tag,root,tool,node,package):
 from plant import Plant
 import extras
 catalog=read(ROOT/'catalog.json');branch=catalog[tag]['entry']
 unit=ROOT/'institutions'/tag;flow=read(unit/'flow.json')
 assert len(flow['steps'])==2
 root.mkdir(parents=True)
 store(root/'capability.json',read(ROOT/'portable-profile.json'))
 estate=root/'operations';bank=root/'inventory';bank.mkdir()
 run=bank/'results';run.mkdir()
 with tempfile.TemporaryDirectory(prefix='institution-',dir=root.parent) as temp:
  pool=Pool(Path(temp),tool,node,list(catalog).index(tag)+1)
  stage_receipt=None
  new_business=None
  try:
   with launch_base(branch,tag,tool,estate,pool) as live:
    pool.courier(flow,unit,root/'repos',True)
    pool.plant=Plant(pool,unit,root,package)
    extras.begin(pool,tag,unit,root,package)
    register(branch,estate,unit,live,pool,bank)
    pool.channels.register(bank)
    from chain import Chain
    pool.chain=Chain(pool,unit,root,bank)
    payout=None
    recovery=None
    portal=None
    sandbox=None
    operations_proof=None
    if tag=='F04':
     from f04_payout.payout import Payout
     payout=Payout(pool.node,pool.tool,{name:pool.host(name).work for name in ('n379','n381')},root,pool.root/'f04-payout-control')
     payout.register(bank)
     from f04_payout.new_business import NewBusiness
     new_business=NewBusiness(payout,{name:pool.host(name).work for name in ('n839','n281')})
     new_business.register(bank)
     from f04_payout.disaster_recovery import DisasterRecovery
     recovery=DisasterRecovery(payout,{name:pool.host(name).work for name in ('n381','n535')})
     recovery.register(bank)
     from f04_payout.customer_portal import CustomerPortal
     portal=CustomerPortal(payout,pool.host('n509').work)
     portal.register(bank)
     from f04_payout.policy_sandbox import PolicySandbox
     sandbox=PolicySandbox(payout,pool.host('n750').work)
     sandbox.register(bank)
     from f04_payout.operational_attribution import OperationalProof
     operations_proof=OperationalProof(pool,root)
     from f04_payout_stage.native_hook import StageReceipt
     stage_receipt=StageReceipt(node,root,pool.root/'payout-stage-private','native-container-direct-tls')
    for n in (1,2):
     ph=step(branch,live,n)
     out=root/('round-'+str(n));out.mkdir()
     (run/out.name).mkdir()
     pool.plant.provision(n)
     materialize(pool,n,ph,unit,out)
     pool.plant.ready(n)
     pool.exchange(n,out/'exchange')
     sampled=read(ph/'scope.json')['targets']
     pool.plant.complete(n,out)
     more=extras.extend(pool,n,out,bank)
     if payout is not None:payout.bind_native(n,out)
     if new_business is not None:new_business.bind_native(n,out)
     if recovery is not None:recovery.bind_native(n,out)
     if portal is not None:
      original_portal_scope=[dict(**s.peer,node=s.host.name) for s in pool.endpoints if s.target in sampled and s.host.name=='n509']
      portal.bind_native(n,out,original_portal_scope,out/'notes.json')
     if sandbox is not None:sandbox.bind_native(n,out)
     for extra in [pool.transport,pool.gateway]:
      if extra:sampled.append(extra.target)
     selected=[dict(**s.peer,node=s.host.name,alias=s.role) for s in pool.endpoints if s.target in sampled]
     check(len(selected)==len(sampled),'target coverage')
     if operations_proof is not None:operations_proof.observe(n,out,selected+more)
     scope=out/'scope.json'
     if stage_receipt is not None:
      store(scope,dict(phase=n,targets=selected+more,hosts=pool.stats()))
      with (out/'technical/f04-sampling-scope.json').open('xb') as bound:
       bound.write(scope.read_bytes())
      stage_receipt.before_seal(n,out)
     pool.plant.sign_scope(n,out)
     if stage_receipt is not None:stage_receipt.after_seal(n)
     else:store(scope,dict(phase=n,targets=selected+more,hosts=pool.stats()))
     store(out/'interviews.json',[s for s in read(unit/'interviews.json') if s['after_collection']==n])
     print('READY',tag,n,flush=True)
     if mode=='start':
      op=input().strip()
      if op=='reset' and n<2:store(root/'partial.json',dict(after=n));break
      check(op==('next' if n==1 else 'reset'),'next then reset')
    if operations_proof is not None and not (root/'partial.json').exists():
     operations_proof.close_after_collection()
  finally:
   try:
    if stage_receipt is not None:stage_receipt.close()
   finally:
    try:
     if new_business is not None:new_business.close()
    finally:pool.stop()
 store(root/'shutdown.json',dict(exit=pool.exits,temporary_removed=not Path(temp).exists()))
 if not (root/'partial.json').exists():
  from verify import verify
  store(root/'files.json',files(root));verify(tag,root,tool)
  print('VERIFIED',tag,flush=True)
if __name__=='__main__':
 check(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use -I -B')
 check(len(sys.argv)==7 and sys.argv[1:3]==['start','F04'],'start F04 only')
 run(sys.argv[1],sys.argv[2],*(Path(p).resolve() for p in sys.argv[3:7]))
