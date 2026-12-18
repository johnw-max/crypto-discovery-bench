"""R03 live hooks. Exchange documents and per-round custody are bound before the READY seal."""
import base64,json
from r03_journal import sample
from r03_retention import validate_basket
from r03_roles import APPS,SOURCE,ROOT,CASE,ProcessBook,mandate,emit,hashfile,files,check,pack,sha,read,key_identity,pre,prepare_commit,record

def start(pool,live,n,out):
    if n==1:
        pool.duty=mandate(pool.tool,pool.root)
        check(read(out.parent/'operations/activity/events.json')==sample(SOURCE,1),'cart source')
        prior=None
    else:
        older=out.parent/'round-1'
        check_readback(older,1)
        prior=read(older/'cold-chain/formed.json')
    def store(host):
        return pool.root/'private-controls' if host=='controls' else pool.host(host).work
    dock=['DockA']+(['DockB'] if n==2 else [])
    certs={k:pair[1] for k,pair in pool.duty.items()}
    for name in dock:certs[name]=(live.work/(key_identity(name)+'.crt')).read_bytes()
    def use(alias):
        if alias in pool.duty:return pool.duty[alias][0]
        check(alias in dock,'uncommissioned signer')
        return (live.work/(key_identity(alias)+'.key')).read_bytes()
    actor=ProcessBook(pool.node,store,certs,use,n)
    step=pool.flow['steps'][n-1]
    source=pre(actor,step,prior)
    step.update(input=source['input'],context=source['context'])
    emit(out/'cold-chain/formed.json',source)
    return actor

def receipt(out):
    sender=(out/'exchange/sender.pem').read_bytes()
    worker=(out/'nodes/svc-pick-handoff/unit/signer.pem').read_bytes()
    check(sha(sender)==hashfile(out.parent/'repos/n876/signer.pem'),'wrong dispatch origin')
    check(sha(worker)==read(out.parent/'role-identities.json')['signers']['pick-handoff'],'wrong handoff identity')
    tx=read(out/'exchange/inbox.json')
    check(base64.b64decode(tx['message'],validate=True)==(out/'exchange/document.json').read_bytes(),'payload replaced')
    handoff=read(out/'transactions/pick-handoff.json')
    check(json.loads(base64.b64decode(handoff['payload'],validate=True))['inputSHA256']==hashfile(out/'transactions/pick-handoff.input.json'),'assignment input')
    return dict(inbox=tx,handoff=handoff,response=read(out/'exchange/result.json')),{'n876':sender,'pick-handoff':worker}

def finish(pool,actor,n,out):
    source=read(out/'cold-chain/formed.json')
    request=prepare_commit(actor,source,*receipt(out))
    earlier=read(out.parent/'round-1/exchange/result.json') if n==2 else None
    decision=record(actor,request,source,earlier)
    emit(out/'cold-chain/decision.json',decision)
    emit(out/'cold-chain/events.json',actor.actions)
    installed=actor.export(out)
    emit(out/'cold-chain/installs.json',installed)
    vol=read(out/'volumes.json')
    if n==2:
        # This original basket was not sampled again. Its retained installation still exists.
        old=read(out.parent/'round-1/cold-chain/installs.json')['n216/basket']
        home=actor.home('n216')/'apps/basket'
        check({k:v for k,v in files(home).items() if k!='register.json'}==old,'lost checkout install')
        check(read(home/'register.json')=={source['input']['order']:source['cart']},'lost checkout source')
        vol['retained'].setdefault('n216',{})['basket']=old
        emit(out/'cold-chain/basket-check.json',dict(register_sha256=hashfile(home/'register.json')))
    for (host,name),path in actor.deployed.items():
        if host=='controls':continue
        live={k:v for k,v in files(path).items() if k!='register.json'}
        location=host+'/'+name
        if location in installed:
            check(live==installed[location],'wrong application copy')
            selected=vol['selected'].setdefault(host,[])
            check(name not in selected,'volume collision')
            selected.append(name)
        else:
            check(n==2 and live==read(out.parent/'round-1/cold-chain/installs.json')[location],'unexpected resampling')
        vol['retained'].setdefault(host,{})[name]=live
    (out/'volumes.json').write_text(json.dumps(vol,indent=2)+'\n',encoding='utf8')
    doc=read(out/'technical/readback.json')
    original=doc['selected']
    check(all(hashfile(out/'nodes'/k)==v for k,v in original.items()),'original material changed')
    doc['selected']=files(out/'nodes')
    check(set(doc['selected'])-original.keys()=={a+'/'+k for a,v in installed.items() for k in v},'sampling drift')
    (out/'technical/readback.json').write_text(json.dumps(doc,indent=2)+'\n',encoding='utf8')

def index(out,n):
    source=read(out/'cold-chain/formed.json')
    step=read(CASE/'flow.json')['steps'][n-1]
    check(source['input']==step['input'] and source['context']==step['context'],'window mismatch')
    for worker in ('former-holds','south-capacity'):
        check(read(out/'transactions'/(worker+'.input.json'))['context']==source['context'],'worker context')
    post,keys=receipt(out)
    for role,pub in keys.items():
        check((out/'nodes/n410/inbound-desk'/(role+'.pem')).read_bytes()==pub,'different seal')
    vol=read(out/'volumes.json')
    installed=read(out/'cold-chain/installs.json')
    inventory=read(out/'technical/readback.json')['selected']
    if n==2:
        # No process access or writes from the archive reader.
        first=out.parent/'round-1/cold-chain'
        check(not (out/'nodes/n216/basket').exists(),'unexpected second basket copy')
        validate_basket(read(first/'formed.json'),source,read(first/'events.json'),
            read(first/'installs.json')['n216/basket'],vol['retained']['n216']['basket'],
            vol['selected'],inventory,read(out/'cold-chain/basket-check.json')['register_sha256'])
    for location,data in installed.items():
        host,app=location.split('/')
        check(app in vol['selected'][host] and vol['retained'][host][app]==data==files(out/'nodes'/location),'wrong selected programs')
        check(all(inventory[location+'/'+k]==v for k,v in data.items()),'missing retained file')
    events=read(out/'cold-chain/events.json')
    for row in events:
        check(row['pid']>0 and row['began']<row['ended'] and row['code']==hashfile(APPS/row['program'])==row['installed'][row['program']],'unbound execution')
        check(sha(pack(row['request']))==row['input_sha'] and sha(pack(row['output']))==row['output_sha'],'application integrity')
    check([e['request']['native'] for e in events if e['program']=='south.mjs' and 'allocated' in e['output']]==[post,post],'native delivery')
    anchors=['inventory/cmdb-export.csv','inventory/amendment.csv','inventory/names.csv','operations/activity/events.json','role-identities.json']
    if n==2:
        anchors.extend(['round-1/cold-chain/formed.json','round-1/technical/operation.json','round-1/exchange/result.json'])
    evidence=['scope.json','volumes.json','interviews.json','hsm-keys.csv','exchange/document.json','exchange/inbox.json','exchange/result.json',
        'exchange/sender.pem','technical/index.json','nodes/svc-pick-handoff/unit/signer.pem']
    return dict(stage=n,source=hashfile(ROOT/'manifest.json'),root_inputs={k:hashfile(out.parent/k) for k in anchors},
            attachments={k:hashfile(out/k) for k in evidence},records=files(out/'cold-chain'),workers=files(out/'transactions'),
            examples={'reference/zone_reserve.py':hashfile(out/'references/reference/zone_reserve.py')},
            roles=files(out.parent/'repos'),software=files(out/'software'),duties=files(APPS))

def bind(out,n):
    tech=out/'technical'
    check(not (tech/'operation.json').exists() and not (tech/'operation.sig').exists(),'late addition')
    emit(tech/'fulfilment.json',index(out,n))

def check_readback(out,n):
    tech=out/'technical'
    check(index(out,n)==read(tech/'fulfilment.json'),'changed record')
    check(read(tech/'operation.json')['parts']['fulfilment.json']==hashfile(tech/'fulfilment.json'),'missing seal')
