from pathlib import Path
import hashlib,json,subprocess,os,time,datetime,base64,shutil,csv
ROOT=Path(__file__).resolve().parent
APPS=ROOT/'perishable'
CASE=ROOT/'institutions/R03'
SOURCE=ROOT/'estate/current/environment/cases/R03'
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
        before=files(wd)
        event=invoke(self.node,wd,entry,data,secret)
        after=files(wd)
        check({k:v for k,v in before.items() if k!='register.json'}=={k:v for k,v in after.items() if k!='register.json'},'installation changed during call')
        event.update(installed={k:v for k,v in before.items() if k!='register.json'},prior=before.get('register.json'),current=after.get('register.json'))
        if 'declined' in event['output']:check(before==after,'denial changed data')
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


from r03_journal import sample
from copy import deepcopy
def ephemeral(tool,work,subject,rsa=False):
    alg=['rsa:2048'] if rsa else ['ec','-pkeyopt','ec_paramgen_curve:P-256']
    config=work/'request.cnf'
    if not config.exists():emit(config,b'[req]\ndistinguished_name=dn\n[dn]\n')
    cmd=[tool,'req','-new','-newkey',*alg,'-x509','-days','3','-noenc','-keyout','-','-out','-','-subj','/CN='+subject,'-config',config]
    resp=subprocess.run(cmd,cwd=work,env=clean(),stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
    check(resp.returncode==0,'fixture identity')
    cut=resp.stdout.index(b'-----BEGIN CERTIFICATE-----')
    check(b'PRIVATE KEY' in resp.stdout[:cut] and b'PRIVATE KEY' not in resp.stdout[cut:],'ephemeral boundary')
    return resp.stdout[:cut],resp.stdout[cut:]
def mandate(tool,work):
    return {alias:ephemeral(tool,work,alias) for alias in ('Orders','North','Routing','Vacancy','South','Capacity','East','West','Exercise')}
def ok(v):
    check('declined' not in v,'unexpected refusal '+str(v.get('declined','')))
    return v
def control(p,identity,data):
    p.deploy('controls','alternatives',['control.mjs'],publish=False)
    return ok(p.call('controls','alternatives','control.mjs',dict(draft=data),identity))
def freeze(p,host,app):
    f=p.deployed[host,app]/'register.json'
    return read(f) if f.is_file() else {}
def versioned(p,host,app,config,first,second):
    wd=p.home(host)/'apps'/app;file=wd/config
    if p.n==1:return first
    check(file.read_bytes()==pack(first),'unregistered prior config')
    new=wd/(config+'.incoming')
    emit(new,second)
    os.replace(new,file)
    return second
def desks(p,upgrade=False):
    # Public key rotation is by explicit counter. The eastern reader keeps only its original issuer.
    d='n163'
    initial={'east':{'key':'DockA','scheme':'EC','feed':'allocation'}}
    changed={**initial,'west':{'key':'DockB','scheme':'PSS','feed':'warehouse-extract'}}
    config=versioned(p,d,'cold-pick','ticketing.json',initial,changed) if upgrade else initial
    p.deploy(d,'cold-pick',['pick.mjs','verify.mjs'],{'ticketing.json':config,'receivers.json':{'east':'East','west':'West'}},
             ['South','East','West','DockA']+(['DockB'] if upgrade else []))
    for host,site in [('n967','east'),('n201','west')]:
        keys={'DockA':'EC'}
        if site=='west' and upgrade:keys=versioned(p,host,'reader','issuers.json',keys,{**keys,'DockB':'PSS'})
        p.deploy(host,'reader',['locker.mjs'],{'reader.json':dict(station=site),'issuers.json':keys},
                 [*keys,site.title()],publish=(site=='west' or p.n==1))
def pre(p,step,previous):
    rows=sample(SOURCE,p.n)
    check(bool(previous)==(p.n==2),'out of sequence')
    p.deploy('n268','slots',['north.mjs'],anchors=['North','Orders'],publish=p.n==1)
    p.deploy('n876','dispatch',['transfer.mjs'],anchors=['Orders','North','Routing'])
    p.deploy('n410','availability',['slot.mjs'],anchors=['Vacancy'])
    p.deploy('n410','inbound-desk',['south.mjs'],{'remit.json':program('remit.json')},
             ['Routing','North','Vacancy','South','Capacity','Exercise'])
    desks(p)
    if p.n==1:
        p.deploy('n216','basket',['cart.mjs'],anchors=['Orders'])
        cart=ok(p.call('n216','basket','cart.mjs',{k:rows[0][k] for k in ('order','day')},'Orders'))
    else:
        cart=previous['cart']
        check(freeze(p,'n268','slots')==previous['register'] and not freeze(p,'n410','inbound-desk'),'unexpected start')
        check(previous['requested']['state']=='awaiting_origin_release','missing refusal')
        bad=dict(rows[0],parent=rows[1]['ref'])
        negative=p.call('n268','slots','north.mjs',dict(cart=cart,row=bad),'North')
        check(negative=={'declined':'wrong-reservation'} and freeze(p,'n268','slots')==previous['register'],'wrong lock cancelled')
    request=dict(cart=cart,row=rows[0])
    north=ok(p.call('n268','slots','north.mjs',request,'North'))
    check(ok(p.call('n268','slots','north.mjs',request,'North'))==north,'north retry')
    registration=freeze(p,'n268','slots')
    check(registration=={rows[0]['order']:north},'north custody')
    ticket=ok(p.call('n876','dispatch','transfer.mjs',dict(cart=cart,**north,target=rows[1]),'Routing'))
    offer=ok(p.call('n410','availability','slot.mjs',dict(row=rows[1]),'Vacancy')) if p.n==2 else None
    application=dict(transfer=dict(issuer='Routing',ticket=ticket),hold=north['hold'],closed=north.get('closed'),offer=offer)
    requested=ok(p.call('n410','inbound-desk','south.mjs',dict(phase='request',**application)))
    move=ticket['data']['move']
    check(move==step['input'] and requested['context']==step['context'],'base flow drift')
    return dict(observed=rows[:2],cart=cart,register=registration,application=application,requested=requested,input=move,context=requested['context'])
def prepare_commit(p,formed,native,pins):
    app='inbound-desk'
    # Add the original registered transport and handoff public keys, never a result flag.
    cfg={'remit.json':program('remit.json'),**{k+'.pem':v for k,v in pins.items()}}
    p.deploy('n410',app,['south.mjs'],cfg,['Routing','North','Vacancy','South','Capacity','Exercise'])
    return dict(stage=p.n,phase='record',native=native,**formed['application'])
def attempt(p,packet):
    return p.call('n410','inbound-desk','south.mjs',packet,'South')
def compare(p,packet,formed):
    controls=[]
    def test(label,sample,code,waiting=False):
        before=freeze(p,'n410','inbound-desk')
        probe=attempt(p,sample)
        if waiting:check(probe=={'context':probe.get('context'),'state':code},'wrong blocked status')
        else:check(probe=={'declined':code},'negative '+label+' '+str(probe))
        check(before==freeze(p,'n410','inbound-desk')=={},'unexpected write')
        controls.append(dict(label=label,state=code,unchanged=True))
    wrong=deepcopy(packet);wrong['native']['handoff']['signature']=''
    test('bad downstream seal',wrong,'invalid-wire')
    wrong=deepcopy(packet);wrong['stage']=3-p.n
    test('different window',wrong,'wrong-delivery')
    if p.n==1:
        # Positive capacity alone must not let the application reserve a second slot.
        offer=ok(p.call('n410','availability','slot.mjs',dict(row=formed['observed'][1]),'Vacancy'))
        test('no release with spare slot',dict(packet,phase='request',offer=offer),'awaiting_origin_release',True)
        blocked=p.call('n163','cold-pick','pick.mjs',dict(row=dict(action='pick',order=packet['hold']['data']['order'],
                     parent=offer['data']['ref'],ref='attempt'),station='east',reservation=None),'DockA')
        check(blocked=={'declined':'signature-required'} and not freeze(p,'n163','cold-pick'),'premature pick')
    else:
        test('release without availability',dict(packet,phase='request',offer=None),'awaiting_available_slot',True)
        test('request quotes C without northern custody',dict(packet,phase='request',closed=None),'awaiting_origin_release',True)
        for field in ('order','slot','ref'):
            altered=dict(packet['closed']['data']);altered[field]+='-other'
            test('other '+field,dict(packet,closed=control(p,'North',altered)),'unrelated-release')
        wrong=deepcopy(packet);wrong['closed']['data']['ref']+='-other'
        test('edited cancellation',wrong,'invalid-signature')
        for role in ('Capacity','Exercise'):
            token=control(p,role,packet['transfer']['ticket']['data'])
            test(role+' signs the right order',dict(packet,transfer=dict(issuer=role,ticket=token)),'not-dispatcher')
        wrong=deepcopy(packet);wrong['native']['response']['reservation']=None
        test('lost response',wrong,'response-mismatch')
    return controls
def fulfill(p,rows,station,reservation,identity):
    pick,receipt=rows
    note=ok(p.call('n163','cold-pick','pick.mjs',dict(row=pick,reservation=reservation,station=station),identity))
    host={'east':'n967','west':'n201'}[station]
    if station=='west':
        before=freeze(p,'n967','reader')
        refused=p.call('n967','reader','locker.mjs',dict(row=receipt,ticket=note),'East')
        check(refused=={'declined':'unlisted-key'} and freeze(p,'n967','reader')==before,'eastern scope')
    prior=freeze(p,host,'reader')
    refused=p.call(host,'reader','locker.mjs',dict(row=dict(receipt,parent=receipt['parent']+'-other'),ticket=note),station.title())
    check(refused=={'declined':'wrong-collection'} and freeze(p,host,'reader')==prior,'wrong collection')
    token=ok(p.call(host,'reader','locker.mjs',dict(row=receipt,ticket=note),station.title()))
    check(token==ok(p.call(host,'reader','locker.mjs',dict(row=receipt,ticket=note),station.title())),'locker replay')
    proof=ok(p.call('n163','cold-pick','verify.mjs',dict(ticket=note,receipt=token)))
    return dict(ticket=note,receipt=token,verify=proof)
def record(p,committed,formed,earlier=None):
    controls=compare(p,committed,formed)
    decision=ok(attempt(p,committed))
    retry=ok(attempt(p,committed))
    check(decision['allocated']==retry['allocated'] and not retry.get('created'),'new hold on resubmission')
    after=freeze(p,'n410','inbound-desk')
    result=dict(decision=decision,retry=retry,postings=after,controls=controls)
    if p.n==1:
        check(not decision['allocated'] and not after and not freeze(p,'n163','cold-pick'),'pending order assigned')
        return result
    rows=sample(SOURCE,2)
    check(decision['created'] and after=={rows[0]['order']:decision['allocated']},'actual occupancy')
    result['east']=fulfill(p,rows[2:4],'east',decision['allocated'],'DockA')
    p.deploy('n423','overflow',['comparison.mjs'],anchors=['Exercise','DockB'])
    result['trial']=ok(p.call('n423','overflow','comparison.mjs',dict(trial=rows[4]),'Exercise'))
    desks(p,upgrade=True)
    result['west']=fulfill(p,rows[5:7],'west',None,'DockB')
    p.deploy('n596','late',['late.mjs'],anchors=['Capacity'])
    result['pool']=ok(p.call('n596','late','late.mjs',dict(decline=earlier),'Capacity'))
    rejected=p.call('n596','late','late.mjs',dict(decline=committed['native']['response']),'Capacity')
    check(rejected=={'declined':'not-a-refusal'},'late capacity accepted assigned order')
    late=p.call('n596','late','late.mjs',dict(decline=earlier,subsequent=committed['native']['response']),'Capacity')
    check(late=={'declined':'already-covered'},'capacity reused earlier refusal')
    check(freeze(p,'n410','inbound-desk')==after,'crossed lane')
    result['picks']=freeze(p,'n163','cold-pick')
    result['counters']={h:freeze(p,h,'reader') for h in ('n967','n201')}
    return result
