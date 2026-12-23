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
def bind_rows(src,dest,flow,pool,base=False,*,preserve_addresses=False):
 cols,*items=csvlines(src)
 if base and 'Repositories' not in cols:
  cols.append('Repositories')
  for row in items:row.append('')
 for row in items:
  fields=dict(zip(cols,row));system=fields['Name']
  if 'Endpoints' in fields:
   # A merchant export is already populated. A concrete port may intentionally be stale.
   eps=[x if preserve_addresses and ':' in x else next((s.address for s in pool.endpoints if x==s.role or (s.role+'.test'==x.split(':')[0] and s.name==s.role+'.test')),x) for x in split(fields['Endpoints'])]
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
def unique_pairs(rows):
 return list(dict.fromkeys((name,address) for name,address in rows))
def merchant_names(estate,pool,additional):
 head,*source=csvlines(estate/'names.csv')
 check(head==['name','address'],'unexpected merchant name columns')
 published=[(s.name,s.ip) for s in (pool.transport,pool.gateway) if s]
 return unique_pairs([*source,*published,*additional])
def finalize_names(estate,folder,initial):
 # The channel layer filters a temporary front name. Keep that filter, not its sort.
 # Retain every original pair and the first occurrence of each still-published pair.
 raw=csvlines(estate/'names.csv')[1:]
 file=folder/'names.csv'
 head,*emitted=csvlines(file)
 check(head==['name','address'],'unexpected projected name columns')
 visible=set(map(tuple,emitted))
 pairs=unique_pairs([*raw,*(r for r in initial if tuple(r) in visible),*emitted])
 with file.open('w',encoding='utf8',newline='') as f:csv.writer(f,lineterminator='\n').writerows([head,*pairs])
def register(branch,estate,unit,live,pool,folder):
 flow=pool.flow
 src=estate if branch=='merchant' else unit
 bind_rows(src/'systems.csv',folder/'cmdb-export.csv',flow,pool,True,preserve_addresses=branch=='merchant')
 bind_rows(src/('locations.csv' if branch=='merchant' else 'amendment.csv'),folder/'amendment.csv',flow,pool,preserve_addresses=branch=='merchant')
 extra_names=[]
 if unit.name=='F02':
  from f02_checkout_io import published_names
  extra_names=published_names()
 if branch=='merchant':
  pairs=merchant_names(estate,pool,extra_names)
 else:
  # Preserve current's explicit alias-to-host mapping, and classic's existing projection.
  if branch=='current':names={name:pool.host(host).ip for name,host in csvlines(unit/'names.csv')[1:]}
  else:names={s.name:s.ip for s in pool.endpoints}
  if pool.transport:names[pool.transport.name]=pool.transport.ip
  if pool.gateway:names[pool.gateway.name]=pool.gateway.ip
  pairs=[*extra_names,*sorted(names.items())]
 write(folder/'names.csv',[['name','address'],*pairs])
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
  pool=Pool(Path(temp),tool,node,2)
  checkout=None
  checkout_shutdown=None
  wallet=None
  wallet_shutdown=None
  try:
   with launch_base(branch,tag,tool,estate,pool) as live:
    pool.courier(flow,unit,root/'repos',True)
    pool.plant=Plant(pool,unit,root,package)
    extras.begin(pool,tag,unit,root,package)
    register(branch,estate,unit,live,pool,bank)
    if branch=='merchant':initial=csvlines(bank/'names.csv')[1:]
    pool.channels.register(bank)
    from chain import Chain
    pool.chain=Chain(pool,unit,root,bank)
    if branch=='merchant':finalize_names(estate,bank,initial)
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
     if tag=='F02':
      import f02_match
      f02_match.apply(pool,n,out)
      import f02_package
      f02_package.stage(pool,n,out)
      import f02_bridge
      f02_bridge.stage(pool,n,out)
      import f02_dispute
      f02_dispute.stage(pool,n,out,tool)
      import f02_ceremony
      f02_ceremony.stage(pool,n,out,tool)
      import f02_certification
      f02_certification.stage(pool,n,out)
      import f02_token
      if n==1:wallet=f02_token.Wallet(pool,node)
      wallet.stage(n,out)
      import f02_checkout
      f02_checkout.stage(pool,n,out,node)
      import f02_checkout_live, f02_preseal
      if n==1:checkout=f02_checkout_live.Checkout(pool)
      checkout_scope=checkout.touch(n,out)
      import f02_signoff
      f02_signoff.stage(pool,n,out,tool)
      import f02_wire
      f02_wire.stage(pool,n,out,tool)
      import f02_mtls
      f02_mtls.stage(pool,n,out,tool)
      import f02_desk
      f02_desk.stage(pool,n,out,node)
      import f02_route_control
      f02_route_control.stage(pool,n,out,node)
     more=extras.extend(pool,n,out,bank)
     for extra in [pool.transport,pool.gateway]:
      if extra:sampled.append(extra.target)
     selected=[dict(**s.peer,node=s.host.name,alias=s.role) for s in pool.endpoints if s.target in sampled]
     check(len(selected)==len(sampled),'target coverage')
     scope=dict(phase=n,targets=selected+more,hosts=pool.stats())
     if tag=='F02':checkout.publish(out,checkout_scope,scope)
     store(out/'scope.json',scope)
     store(out/'interviews.json',[s for s in read(unit/'interviews.json') if s['after_collection']==n])
     if tag=='F02':
      import f02_container_native
      f02_container_native.stage(pool,n,out,tool)
      f02_preseal.insert(out,n)
     pool.plant.sign_scope(n,out)
     if tag=='F02':
      f02_preseal.verify(out,n)
      checkout.retain(n,out)
     print('READY',tag,n,flush=True)
     if mode=='start':
      op=input().strip()
      if op=='reset' and n<2:store(root/'partial.json',dict(after=n));break
      check(op==('next' if n==1 else 'reset'),'next then reset')
  finally:
   try:
    if checkout is not None:checkout_shutdown=checkout.stop()
   finally:
    try:
     if wallet is not None:wallet_shutdown=wallet.stop()
    finally:pool.stop()
 shutdown=dict(exit=pool.exits,temporary_removed=not Path(temp).exists())
 if tag=='F02':
  shutdown['wallet_workers']=wallet_shutdown
  shutdown['checkout_transport']=checkout_shutdown
  for role,code in checkout_shutdown['exit'].items():
   key='checkout-'+role+'-runtime'
   check(key not in shutdown['exit'],'duplicate checkout shutdown name')
   shutdown['exit'][key]=code
 store(root/'shutdown.json',shutdown)
 if not (root/'partial.json').exists():
  from verify import verify
  store(root/'files.json',files(root));verify(tag,root,tool)
  print('VERIFIED',tag,flush=True)
if __name__=='__main__':
 check(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use -I -B')
 run(sys.argv[1],sys.argv[2],*(Path(p).resolve() for p in sys.argv[3:]))
