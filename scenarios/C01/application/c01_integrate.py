"""Only invoked by the C01 live kit. Roles use separate working directories and short-lived child processes."""
from release_ops import ROOT,CASE,SOURCE,APPS,read,hashfile,files,material,ProcessBook,provision,restore,emit,check,keep_records,pack,sha
from release_journal import events
import base64,hashlib,json
def open_edition(pool,live,n):
    def home(host):
        if host=='prior-simulation':return pool.root/'historical-input'
        return pool.host(host).work
    certs={name:(live.work/(material(name)+'.crt')).read_bytes() for name in ('witness','K-OLD','K-NEW','K-REC')}
    def signing(name):
        check(n==1 and name in certs,'attempted re-issuance')
        return (live.work/(material(name)+'.key')).read_bytes()
    return ProcessBook(pool.node,home,certs,signing,n)
def start(pool,live,n,out):
    actor=open_edition(pool,live,n)
    if n==1:
        job=out.parent/'operations/activity/events.json'
        check(read(job)==events(SOURCE),'activity changed')
        proof=provision(actor,read(job),read(SOURCE/'business/inputs.json'),pool.flow['steps'][0]['context'])
        emit(out/'publisher/deposit.json',proof)
        for id in proof['preload']:
            emit(out/'publisher/cache'/id/'time-cache.json',(actor.home(id)/'preload/time-cache.json').read_bytes())
    else:
        check_previous(out)
    return actor
def check_previous(out):
    old=out.parent/'round-1'
    check_readback(old,1)
    return read(old/'publisher/deposit.json')
def finish(pool,actor,n,out):
    deposit=read(out/'publisher/deposit.json') if n==1 else check_previous(out)
    envelope=read(out/'exchange/inbox.json')
    check(base64.b64decode(envelope['message'],validate=True)==(out/'exchange/document.json').read_bytes(),'unbound envelope')
    review=out/'transactions/restore-review.json'
    key=out/'nodes/svc-restore-review/unit/signer.pem'
    check(hashfile(key)==read(out.parent/'role-identities.json')['signers']['restore-review'],'reviewer key changed')
    original=out/'exchange/sender.pem'
    check(hashfile(original)==hashfile(out.parent/'repos'/pool.flow['sender']/'signer.pem'),'archive key changed')
    result=restore(actor,pool.flow['steps'][n-1],deposit,envelope,read(review),original.read_bytes(),key.read_bytes())
    emit(out/'publisher/restore.json',result)
    emit(out/'publisher/transactions.json',actor.actions)
    keep_records(actor,out)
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
    emit(out/'publisher/programs.json',installed)
def index(out,n):
    manifest=read(ROOT/'manifest.json')
    spec=read(CASE/'flow.json')
    rels=['scope.json','volumes.json','interviews.json','hsm-keys.csv','exchange/document.json','exchange/inbox.json',
          'exchange/result.json','transactions/restore-review.json','exchange/sender.pem','nodes/svc-restore-review/unit/signer.pem']
    selection=read(out/'publisher/programs.json')
    observed=read(out/'technical/readback.json')['selected']
    for app,entries in selection.items():
        check(files(out/'nodes'/app)==entries,'retained bytes differ')
        host,name=app.split('/')
        vol=read(out/'volumes.json')
        check(name in vol['selected'][host] and vol['retained'][host][name]==entries,'not installed')
        for key,value in entries.items():
            check(observed[app+'/'+key]==value,'not selected')
            if key.endswith('.mjs'):check(value==manifest['release/'+key],'program substitution')
            rels.append('nodes/'+app+'/'+key)
    for item in read(out/'publisher/transactions.json'):
        check(item['pid']>0 and item['output_sha']==sha(pack(item['output'])) and item['ended']>item['began'] and item['code']==manifest['release/'+item['program']],'program mismatch')
    origin=out.parent/'round-1/publisher/deposit.json'
    original=read(origin)
    state=read(out/'publisher/restore.json')
    check(read(out/'exchange/result.json')['manifest']==spec['steps'][n-1]['context']['manifest'],'wrong delivery ticket')
    if n==2:
        check(state['delivery']['original']==original['markets']['catalogue'][original['index']['data']['product']]['file'],'archive not reused')
    external=['inventory/cmdb-export.csv','inventory/names.csv','inventory/amendment.csv','operations/activity/events.json','role-identities.json']
    return dict(stage=n,source=hashfile(ROOT/'manifest.json'),document=hashfile(out/'exchange/document.json'),
        root_inputs={k:hashfile(out.parent/k) for k in external},deposit=hashfile(origin),
        attachments={k:hashfile(out/k) for k in rels},private=files(out/'publisher'),software=files(out/'software'),
        roles=files(out.parent/'repos'),scoped_sources=files(APPS))
def bind(out,n):
    tech=out/'technical'
    check(not(tech/'operation.json').exists() and not (tech/'operation.sig').exists(),'late addition')
    emit(tech/'publisher.json',index(out,n))
def check_readback(out,n):
    tech=out/'technical'
    check(index(out,n)==read(tech/'publisher.json'),'publisher evidence changed')
    check(read(tech/'operation.json')['parts']['publisher.json']==hashfile(tech/'publisher.json'),'unsigned publisher evidence')
