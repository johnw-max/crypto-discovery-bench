"""Local publisher workflows. Only actual per-process source/config/certificate installs are exposed."""
from pathlib import Path
import hashlib,json,subprocess,os,time,datetime,base64,shutil,csv
ROOT=Path(__file__).resolve().parent
APPS=ROOT/'release'
CASE=ROOT/'institutions/C01'
SOURCE=ROOT/'estate/current/environment/cases/C01'
def read(p):return json.loads(p.read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
def hashfile(p):return sha(p.read_bytes())
def pack(v):return json.dumps(v,separators=(',',':'),ensure_ascii=False).encode()
def files(p):return {k.relative_to(p).as_posix():hashfile(k) for k in sorted(p.rglob('*')) if k.is_file()}
def emit(dst,value):
    dst.parent.mkdir(exist_ok=True,parents=True)
    raw=value if isinstance(value,bytes) else pack(value)
    check(b'PRIVATE KEY-----' not in raw,'secret material')
    with dst.open('xb') as fp:fp.write(raw)
def check(ok,reason):
    if not ok:raise ValueError(reason)
def key_identity(alias):
    return next(k for k,v in read(SOURCE/'layout.json')['identities'].items() if v['subject']==alias)
def material(alias):
    return key_identity('issuer113' if alias=='witness' else alias)
def program(name):
    return (APPS/name).read_bytes()
def clean():
    return {k:v for k,v in os.environ.items() if k.upper() in ('SYSTEMROOT','WINDIR','TMP','TEMP','SYSTEMDRIVE')}
def invoke(node,cwd,entry,data,key=None):
    cmd=[str(node),'--no-addons',entry]
    check(entry in {f.name for f in APPS.glob('*.mjs')} and (cwd/entry).read_bytes()==program(entry),'application identity')
    packet=data if key is None else {**data,'secret':key.decode('ascii')}
    start=time.time_ns()
    with subprocess.Popen(cmd,cwd=cwd,env=clean(),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as task:
        try:raw,err=task.communicate(pack(packet),timeout=15)
        except subprocess.TimeoutExpired:task.kill();task.communicate();raise
    end=time.time_ns()
    check(task.returncode==0,'failed role '+entry+' error digest '+sha(err))
    result=json.loads(raw)
    check(task.pid==result['pid'] and result['version'] and end>start,'actor receipt')
    return dict(pid=task.pid,runtime=result['version'],program=entry,code=hashfile(cwd/entry),began=start,ended=end,
        input_sha=sha(pack(data)),output_sha=sha(pack(result['value'])),output=result['value'])
class ProcessBook:
    def __init__(self,node,home,certificates,signing,stage):
        self.node=node;self.home=home;self.certs=certificates;self.signing=signing
        self.n=stage;self.actions=[];self.deployed={};self.visible={}
    def deploy(self,host,name,code,configs=None,anchors=(),publish=True):
        wd=self.home(host)/'apps'/name
        wd.mkdir(parents=True,exist_ok=True)
        docs={'basis.mjs':program('basis.mjs'),**{k:program(k) for k in code},**(configs or {})}
        for alias in anchors:docs[alias+'.crt']=self.certs[alias]
        for k,doc in docs.items():
            if (wd/k).is_file():check((wd/k).read_bytes()==(doc if isinstance(doc,bytes) else pack(doc)),'application drift')
            else:emit(wd/k,doc)
        self.deployed[host,name]=wd
        if publish:self.visible[host,name]=list(docs)
    def call(self,host,name,entry,data,identity=None):
        secret=None if identity is None else self.signing(identity)
        wd=self.deployed[host,name]
        event=invoke(self.node,wd,entry,data,secret)
        self.actions.append(dict(host=host,app=name,identity=identity,**event))
        return event['output']
    def export(self,out):
        result={}
        for (host,name),fields in self.visible.items():
            app=self.deployed[host,name]
            root=out/'nodes'/host/name
            for k in fields:emit(root/k,(app/k).read_bytes())
            result[host+'/'+name]=files(root)
        return result
def promote(p,events,raw):
    jobs=events[:-1];fleet=events[-1]['installed']
    p.deploy('n961','edition-build',['compose.mjs'],{'editions.json':program('editions.json')})
    versions=p.call('n961','edition-build','compose.mjs',raw['catalog'])
    old={k:v for k,v in versions.items() if v['issuer']=='K-OLD'}
    current={k:v for k,v in versions.items() if v['issuer']=='K-NEW'}
    # This reconstructs the sealed legacy deposit once. No customer role signs an old build.
    p.deploy('prior-simulation','import-material',['attest.mjs'],publish=False)
    p.deploy('n798','publication',['attest.mjs'],anchors=['K-NEW'])
    archived=p.call('prior-simulation','import-material','attest.mjs',dict(task='artifact',items=old),'K-OLD')
    issued=p.call('n798','publication','attest.mjs',dict(task='artifact',items=current),'K-NEW')
    artifacts={**archived,**issued}
    p.deploy('n928','time-archive',['attest.mjs'],anchors=['witness','K-OLD','K-NEW'])
    proof=p.call('n928','time-archive','attest.mjs',dict(task='witness',items=artifacts),'witness')
    bundles={k:dict(file=f,stamp=proof[k])for k,f in artifacts.items()}
    public={k:bundles[k] for k in current}
    p.deploy('n719','promotion',['authorize.mjs'],{'delegation.json':program('delegation.json')})
    eligible=p.call('n719','promotion','authorize.mjs',dict(events=jobs,signals=[]))
    p.deploy('n611','distribution',['mirror.mjs'],anchors=['K-NEW','witness'])
    arrivals=p.call('n611','distribution','mirror.mjs',dict(events=jobs,bundle=public))
    cohorts={'n188':'early','n540':'default','n502':'enterprise-lab','n571':'enterprise','n283':'offline'}
    details={}
    for host,channel in cohorts.items():
        target='package-copy' if channel=='offline' else 'update-desk'
        entry='pack.mjs' if channel=='offline' else 'update.mjs'
        permitted=[j for j in jobs if j['channel']==channel]
        keys=sorted({j['artifact'] for j in permitted})
        selected={k:public[k] for k in keys}
        receipts=[v for v in arrivals if v['event']['channel']==('managed' if channel=='early' else channel)]
        identities=['K-NEW','witness'] if channel in ('early','enterprise-lab') else []
        p.deploy(host,target,[entry],{'client.json':dict(channel=channel)},anchors=identities,publish=channel!='early')
        packet=dict(requests=permitted,shipments=receipts)
        if channel=='offline':packet.update(bundles=selected)
        else:packet.update(previous=raw['installed'].get(channel),approvals=[x for x in eligible if x['channel']==channel],materials=selected)
        details[channel]=p.call(host,target,entry,packet)
        if channel in raw['installed']:
            check(read(p.deployed[host,target]/'population.json')==dict(channel=channel,active=fleet[channel]),'deployment readback')
        if channel=='offline':
            body=(p.deployed[host,target]/'prepared.json').read_bytes()
            check(sha(body)==details[channel]['packages'][0]['sha'],'package bytes')
            details[channel]={**details[channel],'enclosure':json.loads(body)}
    check(fleet=={k:details[k]['active'] for k in raw['installed']},'fleet mismatch')
    return dict(catalogue=bundles,authorizations=eligible,distribution=arrivals,cohorts=details)
def provision(p,events,raw,context):
    result=promote(p,events,raw)
    recovery=read(APPS/'recovery.json')
    issuer='recovery-issuer'
    p.deploy(issuer,'manifest',['checklist.mjs','attest.mjs'],anchors=['K-OLD','witness','K-REC'])
    edition=result['catalogue'][context['product']]
    form=p.call(issuer,'manifest','checklist.mjs',dict(ticket=context,edition=edition))
    sealed=p.call(issuer,'manifest','attest.mjs',dict(task='recovery',items={str(form['manifest']):form}),'K-REC')
    index=sealed[str(form['manifest'])]
    caches={}
    for site in recovery['sites']:
        wd=p.home(site['station'])/'preload'
        capsules={str(v):edition['stamp'] for v in site['prefetch'] if v==form['witness']}
        emit(wd/'time-cache.json',capsules)
        emit(wd/'recovery.json',index)
        caches[site['station']]=files(wd)
    wd=p.home('n517')/'originals'
    emit(wd/'deposit.json',edition)
    return dict(markets=result,index=index,preload=caches,archive=hashfile(wd/'deposit.json'))
def keep_records(p,dest):
    for (host,name),cwd in p.deployed.items():
        for key in ('population.json','prepared.json','inventory.json'):
            path=cwd/key
            if path.is_file():emit(dest/'publisher/receipts'/host/name/key,path.read_bytes())
def restore(p,step,proof,shipment,review,authority,review_key):
    n=p.n
    context=step['context']
    cfg=read(APPS/'recovery.json')
    ticket=dict(archive=read(CASE/'flow.json')['sender'],manifest=context['manifest'],product=context['product'])
    p.deploy('n517','archive-counter',['warehouse.mjs'],
        {'sender.pem':authority,'review.pem':review_key,'ticket.json':ticket},['K-OLD','witness'])
    raw=p.home('n517')/'originals/deposit.json'
    check(hashfile(raw)==proof['archive'],'old deposit changed')
    delivery=p.call('n517','archive-counter','warehouse.mjs',
        dict(delivery=shipment,review=review,edition=read(raw),stage=n))
    verdicts={};posted={}
    for site in cfg['sites']:
        host=site['station']
        if n==1 and host!=read(CASE/'flow.json')['receiver']:continue
        store=p.home(host)/'preload'
        check(files(store)==proof['preload'][host],'different cache at '+host)
        ticket=dict(station=host,manifest=context['manifest'],product=context['product'],
            chain=context['trustedChain'],fromTime=cfg['fromTime'],untilTime=cfg['untilTime'])
        name='restore-console'
        p.deploy(host,name,['restore.mjs','commit.mjs'],{'station.json':ticket},['K-OLD','K-REC','witness'],publish=n==2)
        packet=dict(at=step['at'],delivery=delivery,index=read(store/'recovery.json'),cache=read(store/'time-cache.json'))
        vote=p.call(host,name,'restore.mjs',packet)
        verdicts[host]=vote
        posted[host]=p.call(host,name,'commit.mjs',dict(verdict=vote,artifact=delivery.get('original',{}).get('data')))
        installed=p.deployed[host,name]/'inventory.json'
        check(installed.is_file()==posted[host]['recorded'],'ledger before verification')
        if installed.exists():check(read(installed)==posted[host]['inventory'],'wrong installation')
    final=None
    if n==2:
        p.deploy('n719','expansion',['dispatch-gate.mjs'],{'recovery.json':dict(sites=[{'station':s['station']}for s in cfg['sites']])})
        final=p.call('n719','expansion','dispatch-gate.mjs',posted)
        p.deploy('n188','update-desk',['update.mjs'],{'client.json':dict(channel='early')},['K-NEW','witness'])
    return dict(delivery=delivery,verdicts=verdicts,records=posted,dispatch=final)
