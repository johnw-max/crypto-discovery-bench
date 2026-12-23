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
  try:
   with launch_base(branch,tag,tool,estate,pool) as live:
    pool.courier(flow,unit,root/'repos',True)
    pool.plant=Plant(pool,unit,root,package)
    extras.begin(pool,tag,unit,root,package)
    register(branch,estate,unit,live,pool,bank)
    if tag=="F01":
     import f01_loan
     f01_loan.register(pool,bank)
    pool.channels.register(bank)
    from chain import Chain
    pool.chain=Chain(pool,unit,root,bank)
    for n in (1,2):
     ph=step(branch,live,n)
     out=root/('round-'+str(n));out.mkdir()
     (run/out.name).mkdir()
     pool.plant.provision(n)
     materialize(pool,n,ph,unit,out)
     if tag=="F01": f01_loan.apply(pool,n,out,tool)
     pool.plant.ready(n)
     if tag=='F01':
      loan_peer,loan_payload=f01_loan.publish_to_reporter(pool,n,out)
      import f01_index
      index_peer,index_payload,index_data=f01_index.start(pool,n,out,tool)
     pool.exchange(n,out/'exchange')
     sampled=read(ph/'scope.json')['targets']
     pool.plant.complete(n,out)
     if tag=='F01':
      import f01_deposits
      f01_deposits.apply(pool,n,out)
      import f01_ledger_audit
      ledger_audit_target=f01_ledger_audit.apply(pool,n,out,tool)
      import f01_staff
      f01_staff.apply(pool,n,out,tool)
      import f01_dr
      dr_target=f01_dr.apply(pool,n,out,tool)
      import f01_rehearsal
      f01_rehearsal.apply(pool,n,out,tool)
      import f01_rates
      rates_target=f01_rates.apply(pool,n,out,tool)
     more=extras.extend(pool,n,out,bank)
     if tag=='F01':
      more.append(f01_loan.finish_reporter(pool,n,out,loan_peer,loan_payload))
      more.append(f01_index.finish(pool,n,out,index_peer,index_payload,index_data))
     if tag=='F01':
      more.extend([rates_target,ledger_audit_target])
      if dr_target: more.append(dr_target)
     pool.plant.sign_scope(n,out)
     for extra in [pool.transport,pool.gateway]:
      if extra:sampled.append(extra.target)
     selected=[dict(**s.peer,node=s.host.name,alias=s.role) for s in pool.endpoints if s.target in sampled]
     check(len(selected)==len(sampled),'target coverage')
     store(out/'scope.json',dict(phase=n,targets=selected+more,hosts=pool.stats()))
     store(out/'interviews.json',[s for s in read(unit/'interviews.json') if s['after_collection']==n])
     print('READY',tag,n,flush=True)
     if mode=='start':
      op=input().strip()
      if op=='reset' and n<2:store(root/'partial.json',dict(after=n));break
      check(op==('next' if n==1 else 'reset'),'next then reset')
  finally:pool.stop()
 store(root/'shutdown.json',dict(exit=pool.exits,temporary_removed=not Path(temp).exists()))
 if not (root/'partial.json').exists():
  from verify import verify
  store(root/'files.json',files(root));verify(tag,root,tool)
  print('VERIFIED',tag,flush=True)
if __name__=='__main__':
 check(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use -I -B')
 run(sys.argv[1],sys.argv[2],*(Path(p).resolve() for p in sys.argv[3:]))
