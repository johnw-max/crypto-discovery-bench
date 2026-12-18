from pathlib import Path
import hashlib,json,subprocess,os,time,datetime,base64,shutil,csv
ROOT=Path(__file__).resolve().parent
APPS=ROOT/'interconnect'
CASE=ROOT/'institutions/T02'
SOURCE=ROOT/'estate/current/environment/cases/T02'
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
        self.actions.append(dict(request=data,host=host,app=name,identity=identity,**event))
        return event['output']
    def export(self,out):
        result={}
        for (host,name),fields in self.visible.items():
            app=self.deployed[host,name]
            root=out/'nodes'/host/name
            for k in fields:emit(root/k,(app/k).read_bytes())
            result[host+'/'+name]=files(root)
        return result

from t02_journal import traffic,replies
def identity(tool,work,subject,rsa=False):
    alg=['rsa:3072'] if rsa else ['ec','-pkeyopt','ec_paramgen_curve:P-256']
    config=work/'request.cnf'
    if not config.exists():emit(config,b'[req]\ndistinguished_name=dn\n[dn]\n')
    if subject=='protocol-lab':alg=['ML-DSA-65']
    cmd=[tool,'req','-new','-newkey',*alg,'-x509','-days','3','-noenc','-keyout','-','-out','-','-subj','/CN='+subject,'-config',config]
    result=subprocess.run(cmd,cwd=work,env=clean(),stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
    check(result.returncode==0,'ephemeral identity generation')
    start=result.stdout.index(b'-----BEGIN CERTIFICATE-----')
    secret,pub=result.stdout[:start],result.stdout[start:]
    check(b'PRIVATE KEY' not in pub and b'PRIVATE KEY' in secret,'ephemeral key boundary')
    return secret,pub
def peer_pins(tool,work):
    return {a:identity(tool,work,a) for a in [*[g['id'] for g in grants()],'protocol-lab']}
def grants():return read(APPS/'permissions.json')
def confirmed(response):
    check('declined' not in response,str(response.get('declined','refused')))
    return response
def peer(p,profile,event,at):
    alias=profile['id']
    p.deploy('counterpart',alias,['advise.mjs'],{'mandate.json':profile},publish=False)
    return confirmed(p.call('counterpart',alias,'advise.mjs',dict(entry=event,asOf=at),alias))
def origin(p,identity,payload,scheme):
    p.deploy('counterpart',identity,['issue.mjs'],publish=False)
    return confirmed(p.call('counterpart',identity,'issue.mjs',dict(payload=payload,scheme=scheme),identity))
def admission(p):
    profiles=[
       ('n943','inbound-h',dict(network='H',channel='traffic',cert='CERT-H42',alg='EC',window='H8',ordinary='baseline',**{'from':'01:55'},until='02:15',restore='02:13')),
       ('n943','inbound-t',dict(network='T',channel='traffic',cert='CERT-T18',alg='PSS',window='T8',ordinary='T8',**{'from':'00:00'},until='23:59')),
       ('n147','exercise',dict(network='T',channel='practice',cert='protocol-lab',alg='ML-DSA-65',window='exercise',ordinary=None,**{'from':'02:00'},until='02:20'))]
    result=[]
    for i,at,edition,ref in [(0,'02:00','H8',None),(1,'02:05','T8',None),(2,'02:10','exercise',None),(0,'02:14','H8',None),(0,'02:14','baseline',17)]:
        host,app,cfg=profiles[i];key=cfg['cert']
        p.deploy(host,app,['entry.mjs'],{'admission.json':cfg},[key])
        frame=origin(p,key,dict(channel=cfg['channel'],network=cfg['network'],at=at,edition=edition,ref=ref),cfg['alg'])
        result.append(p.call(host,app,'entry.mjs',dict(frame=frame)))
    check([r.get('declined') for r in result]==[None,None,None,'outside-license',None] and result[-1]['ref']==17,'inbound controls')
    return result
def prepare(p,step,previous):
    check(bool(previous)==(p.n==2),'continuity')
    history=[] if previous else admission(p)
    contract={'contracts.json':program('contracts.json')}
    p.deploy('n135','tariff',['assemble.mjs'],contract)
    source=dict(**traffic(),asOf=step['at'])
    assembled=confirmed(p.call('n135','tariff','assemble.mjs',source))
    check(assembled==step['input'],'CDR total or contract changed')
    p.deploy('n135','interchange',['file.mjs'],contract,['FILE-T12'])
    seals={}
    for row in assembled['batches']:
        if read(APPS/'contracts.json')[row[1]]['inspection']=='signed':
            k=pack(row[:3]).decode()
            seals[k]=previous['files'][k] if previous else confirmed(p.call('n135','interchange','file.mjs',{'record':row},'FILE-T12'))
    replies_signed=previous['advice'].copy() if previous else []
    for item in replies(SOURCE,p.n)[len(replies_signed):]:
        alias=item.pop('issuer')
        replies_signed.append(peer(p,next(g for g in grants() if g['id']==alias),item,step['at']))
    context={'counterpartyReplies':[token['data']['row'] for token in replies_signed]}
    check(context==step['context'],'unexpected event order')
    return dict(input=assembled,context=context,clock=step['at'],source=source,files=seals,advice=replies_signed,inbound=history)
def legacy(p):
    proof=origin(p,'PAY-2022',{'series':'PAY-2022','number':21},'PSS')
    encoded=pack(proof)
    records=[]
    for host,at,number in [('n847','04:05',21),('n372','06:10',21),('n372','06:18',22)]:
        p.deploy(host,'retention',['legacy.mjs'],anchors=['PAY-2022'])
        media=json.loads(encoded) if number==21 else {'data':{'series':'PAY-2022','number':number}}
        result=p.call(host,'retention','legacy.mjs',dict(media=media,number=number))
        records.append(dict(at=at,host=host,record=media,verification=result))
    check(records[0]['verification']['record']==records[1]['verification']['record']==sha(encoded) and records[2]['verification'].get('declined')=='no-signature','historical custody')
    return records
def assessment(p,data,handoff,pins):
    addons={k:program(k) for k in ('contracts.json','permissions.json')}
    for alias in ('n135','batch-reconcile','reply-book'):addons[alias+'.pem']=pins[alias]
    p.deploy('n762','accounting',['clear.mjs'],addons,['FILE-T12',*[x['id'] for x in grants()]])
    return dict(stage=p.n,asOf=data['clock'],dispatch=data['source']['dispatch'],advice=data['advice'],files=data['files'],**handoff)
def submit(p,request):
    return p.call('n762','accounting','clear.mjs',request)
def finalize(p,request):
    initial=confirmed(submit(p,request))
    retry=confirmed(submit(p,request))
    check(retry['ledger']==initial['ledger'] and not retry['applied'],'reposting')
    p.deploy('n762','case-desk',['tickets.mjs'])
    cases=confirmed(p.call('n762','case-desk','tickets.mjs',dict(balances=initial['balances'])))
    ledger=p.deployed['n762','accounting']/'postings.json'
    check(hashfile(ledger)==initial['ledger'],'journal drift')
    return dict(initial=initial,retry=retry,cases=cases,journal=read(ledger),retention=legacy(p) if p.n==2 else [])
