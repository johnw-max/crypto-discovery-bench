"""T02 only. Same-run tariff rollup, exchange and reconciliation signed by distinct roles."""
from t02_roles import ROOT,CASE,SOURCE,APPS,read,hashfile,files,ProcessBook,emit,check,pack,sha,peer_pins,key_identity,prepare,assessment,finalize
from t02_checks import compare
from t02_journal import events
import base64,json
def start(pool,live,n,out):
    def home(host):
        return pool.root/'peer-input' if host=='counterpart' else pool.host(host).work
    previous=None
    if n==1:
        pool.remits=peer_pins(pool.tool,pool.root)
        check(read(out.parent/'operations/activity/events.json')==events(SOURCE),'statement mismatch')
    else:
        r1=out.parent/'round-1'
        check_readback(r1,1)
        previous=read(r1/'settlement/formation.json')
    used=['FILE-T12','CERT-H42','CERT-T18']+(['PAY-2022'] if n==2 else [])
    certs={k:(live.work/(key_identity(k)+'.crt')).read_bytes() for k in used}
    certs.update({k:v[1] for k,v in pool.remits.items()})
    def secret(alias):
        if alias in pool.remits:return pool.remits[alias][0]
        check(alias in used and (n==1 or alias=='PAY-2022'),'uncommissioned use')
        return (live.work/(key_identity(alias)+'.key')).read_bytes()
    p=ProcessBook(pool.node,home,certs,secret,n)
    step=pool.flow['steps'][n-1]
    source=prepare(p,step,previous)
    step.update(input=source['input'],context=source['context'])
    emit(out/'settlement/formation.json',source)
    return p
def handover(out):
    pins={'n135':(out/'exchange/sender.pem').read_bytes()}
    check(sha(pins['n135'])==hashfile(out.parent/'repos/n135/signer.pem'),'sender substitution')
    for role in ['batch-reconcile','reply-book']:
        pins[role]=(out/'nodes'/('svc-'+role)/'unit/signer.pem').read_bytes()
        check(sha(pins[role])==read(out.parent/'role-identities.json')['signers'][role],'worker substitution')
        payload=json.loads(base64.b64decode(read(out/'transactions'/(role+'.json'))['payload'],validate=True))
        check(payload['inputSHA256']==hashfile(out/'transactions'/(role+'.input.json')),'worker input changed')
    message=read(out/'exchange/inbox.json')
    check(base64.b64decode(message['message'],validate=True)==(out/'exchange/document.json').read_bytes(),'unbound notice')
    return dict(notices=message,receipts=read(out/'exchange/result.json'),report=read(out/'transactions/batch-reconcile.json'),
                replyBook=read(out/'transactions/reply-book.json'),exposure=read(out/'technical/index.json')['settlementByCurrency']),pins
def finish(pool,actor,n,out):
    source=read(out/'settlement/formation.json')
    request=assessment(actor,source,*handover(out))
    emit(out/'settlement/rejections.json',compare(actor,request))
    emit(out/'settlement/postings.json',finalize(actor,request))
    emit(out/'settlement/transactions.json',actor.actions)
    installed=actor.export(out)
    vol=read(out/'volumes.json')
    for app,members in installed.items():
        host,name=app.split('/')
        picked=vol['selected'].setdefault(host,[])
        check(name not in picked,'overlap')
        picked.append(name)
        vol['retained'].setdefault(host,{})[name]=members
    (out/'volumes.json').write_text(json.dumps(vol,indent=2)+'\n',encoding='utf8')
    report=read(out/'technical/readback.json')
    check(all(hashfile(out/'nodes'/k)==v for k,v in report['selected'].items()),'prior observation lost')
    before=set(report['selected'])
    report['selected']=files(out/'nodes')
    check(set(report['selected'])-before=={app+'/'+f for app,entries in installed.items() for f in entries},'scope drift')
    (out/'technical/readback.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    emit(out/'settlement/programs.json',installed)
def index(out,n):
    manifest=read(ROOT/'manifest.json')
    spec=read(CASE/'flow.json')
    rels=['scope.json','volumes.json','interviews.json','hsm-keys.csv','exchange/document.json','exchange/inbox.json',
          'exchange/result.json','transactions/batch-reconcile.json','exchange/sender.pem','nodes/svc-batch-reconcile/unit/signer.pem']
    selection=read(out/'settlement/programs.json')
    observed=read(out/'technical/readback.json')['selected']
    for app,entries in selection.items():
        check(files(out/'nodes'/app)==entries,'retained bytes differ')
        host,name=app.split('/')
        vol=read(out/'volumes.json')
        check(name in vol['selected'][host] and vol['retained'][host][name]==entries,'not installed')
        for key,value in entries.items():
            check(observed[app+'/'+key]==value,'not selected')
            if key.endswith('.mjs'):check(value==manifest['interconnect/'+key],'program substitution')
            rels.append('nodes/'+app+'/'+key)
    for item in read(out/'settlement/transactions.json'):
        check(item['pid']>0 and item['output_sha']==sha(pack(item['output'])) and item['ended']>item['began'] and item['code']==manifest['interconnect/'+item['program']],'program mismatch')
    rels+=['transactions/batch-reconcile.input.json','transactions/reply-book.json','transactions/reply-book.input.json','nodes/svc-reply-book/unit/signer.pem','technical/index.json']
    source=read(out/'settlement/formation.json')
    step=spec['steps'][n-1]
    check(source['input']==step['input'] and source['context']==step['context'] and source['clock']==step['at'],'original changed')
    response,pins=handover(out)
    check(read(out/'transactions/reply-book.input.json')['context']==step['context'],'scope mismatch')
    check(all(hashfile(out/'nodes/n762/accounting'/(a+'.pem'))==sha(pub) for a,pub in pins.items()),'different pins')
    origin=out.parent/'round-1/settlement/formation.json'
    if n==2:
        old=read(origin)
        check(source['advice'][:len(old['advice'])]==old['advice'] and source['files']==old['files'],'prior receipts changed')
    external=['inventory/cmdb-export.csv','inventory/names.csv','inventory/amendment.csv','operations/activity/events.json','role-identities.json']
    return dict(stage=n,source=hashfile(ROOT/'manifest.json'),document=hashfile(out/'exchange/document.json'),
        root_inputs={k:hashfile(out.parent/k) for k in external},deposit=hashfile(origin),
        attachments={k:hashfile(out/k) for k in rels},private=files(out/'settlement'),software=files(out/'software'),
        exhibits={'reference/Match.java':hashfile(out/'references/reference/Match.java')},
        roles=files(out.parent/'repos'),scoped_sources=files(APPS))
def bind(out,n):
    tech=out/'technical'
    check(not(tech/'operation.json').exists() and not (tech/'operation.sig').exists(),'late addition')
    emit(tech/'settlement.json',index(out,n))
def check_readback(out,n):
    tech=out/'technical'
    check(index(out,n)==read(tech/'settlement.json'),'settlement evidence changed')
    check(read(tech/'operation.json')['parts']['settlement.json']==hashfile(tech/'settlement.json'),'unsigned settlement evidence')
