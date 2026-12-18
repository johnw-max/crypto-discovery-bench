"""Local organizer: bounded stream derived from the current release, retained bytes and seal checks.
This module is not mounted in any role. Only the server receives the signed originals.
"""
import json,hashlib,base64,shutil,sys
from pathlib import Path

BASE=Path(__file__).resolve().parent
NAME='release-intake'
APP={'app.mjs':'f02-assets/reconcile-receiver.mjs','reconcile-intake.mjs':'f02-assets/reconcile-intake.mjs'}
PUBLIC='trusted-clearing-public.pem'
FILES=(*APP,PUBLIC,'assignment.json','payout.csv')
def check(ok,detail):
    if not ok:raise ValueError('release intake: '+detail)
def read(path):return json.loads(path.read_bytes())
def dump(x):return (json.dumps(x,separators=(',',':'))+'\n').encode('ascii')
def put(path,x):path.write_bytes(dump(x))
def hash_bytes(b):return hashlib.sha256(b).hexdigest()
def sha(p):return hash_bytes(p.read_bytes())
def encode(data):return base64.b64encode(data).decode('ascii')
def decode(text):return base64.b64decode(text,validate=True)
def trust(root):return root/'nodes/reconcile/release-verifier'/PUBLIC
def payout(root):return root/'nodes/reconcile/merchant-matching/payout.csv'
def state(root):return read(root/'technical/f02-merchant-handoff.json')
def pin(root):
    # The recipient's own first-round assignment remains fixed throughout both rounds.
    initial=root.parent/'round-1'
    return dict(batch=state(initial)['batch'],trusted=sha(trust(initial)))
def stream(source,n):
    obj=json.loads(source)
    check(n in (1,2) and obj['stage']==n,'stage')
    if n==1:
        check(obj['release']=='held' and not {'signature','payload'}.intersection(obj),'signed hold')
        return [source]
    sig=decode(obj['signature'])
    payload=decode(obj['payload'])
    batch=json.loads(payload)['batch']
    check(batch.isdigit() and obj['release']=='verified','unexpected release')
    needle=json.dumps(batch).encode()
    check(payload.count(needle)==1,'batch token')
    other=json.dumps(str(int(batch)+1)).encode()
    invalid=bytearray(sig);invalid[-1]^=1
    return [dump(dict(obj,signature=encode(invalid))),
        dump(dict(obj,payload=encode(payload.replace(needle,other,1)))),
        dump({k:v for k,v in obj.items() if k!='signature'}),source]

def stage_recipient(folder,root,n):
    assigned=pin(root)
    if n==1:
        for name,src in APP.items():shutil.copyfile(BASE/src,folder/name)
        shutil.copyfile(trust(root),folder/PUBLIC)
        put(folder/'assignment.json',assigned)
    check(sha(folder/PUBLIC)==assigned['trusted']==sha(trust(root)) and read(folder/'assignment.json')==assigned,
          'trusted recipient key drift')
    check(state(root)['batch']==assigned['batch'],'batch assignment drift')
    shutil.copyfile(payout(root),folder/'payout.csv')
    check(sha(folder/'payout.csv')==state(root)['payout_sha'],'payout drift')
    check(set(x.name for x in folder.iterdir())==set(FILES)|{'ca.pem','test.key','role.pem'}|({'mark-reconcile.json'} if n==2 else set()),
          'unexpected receiver inputs')
    return assigned['trusted']

def retain(record,folder,root):
    role=root/'nodes/reconcile'/NAME
    role.mkdir()
    for fn in FILES:shutil.copyfile(folder/fn,role/fn)
    put(role/'installed.json',record['installed'])
    archive=root/'deployment-proof'/'deliveries'
    archive.mkdir()
    for i,entry in enumerate(record['items'],1):
        body=decode(entry.pop('received_b64'))
        check(entry['seq']==i and hash_bytes(body)==entry['body_sha'],'capture ordering')
        (archive/f'{i}.bin').write_bytes(body)
    rec=record.pop('intake_b64')
    if rec is not None:(role/'review.json').write_bytes(decode(rec))
    put(role/'inbound-log.json',record['items'])
    vol=read(root/'volumes.json')
    readback=read(root/'technical/readback.json')
    check(NAME not in vol['selected']['reconcile'] and NAME not in vol['retained']['reconcile'],'scope collision')
    vol['selected']['reconcile'].append(NAME)
    vol['retained']['reconcile'][NAME]={p.name:sha(p) for p in sorted(role.iterdir())}
    for f in role.iterdir():
        key=f.relative_to(root/'nodes').as_posix()
        check(key not in readback['selected'],'duplicate selected path')
        readback['selected'][key]=sha(f)
    put(root/'volumes.json',vol)
    put(root/'technical/readback.json',readback)

def verify(root,n,rr):
    role=root/'nodes/reconcile'/NAME
    folder=root/'deployment-proof'
    received=folder/'deliveries'
    installation=read(role/'installed.json')
    local=rr['clients'][1]['observation']
    check(installation==local['installed'] and installation['platform']=='linux' and
        installation['node'].startswith('v24.') and installation['openssl'] and
        installation['files']=={x:sha(role/x) for x in FILES},'receipt installation')
    check(all(sha(BASE/path)==sha(role/k) for k,path in APP.items()),'installed modules')
    key=pin(root)
    check(sha(role/PUBLIC)==key['trusted']==sha(trust(root)) and read(role/'assignment.json')==key,'trust from own first assignment')
    check(sha(role/'payout.csv')==sha(payout(root))==state(root)['payout_sha'] and state(root)['batch']==key['batch'],'own batch input')
    check(read(folder/'mark-reconcile.json')['input']==key['trusted'],'recipient marker')
    expected=stream((root/'nodes/clearing/mtls-release/envelope.json').read_bytes(),n)
    check(len(expected)==len(local['items'])==len(rr['deliveries']),'observations missing')
    check(rr['deliveries'][-1]==rr['server_status'][-1] and read(role/'inbound-log.json')==local['items'],'last event drift')
    check({p.name for p in received.iterdir()}=={f'{i}.bin' for i in range(1,len(expected)+1)},'capture set')
    check({p.name for p in role.iterdir()}==set(FILES)|{'installed.json','inbound-log.json'}|({'review.json'} if n==2 else set()),'unexpected intake')
    vol=read(root/'volumes.json')
    selected=read(root/'technical/readback.json')['selected']
    check(NAME in vol['selected']['reconcile'] and vol['retained']['reconcile'][NAME]=={p.name:sha(p) for p in role.iterdir()}
          and all(selected['reconcile/'+NAME+'/'+p.name]==sha(p) for p in role.iterdir()),'selected evidence')
    peer=rr['server_status'][-1]['peer_cert_der_sha']
    cases=[('hold_notice',None,None,None)] if n==1 else [
        ('signature_rejected',False,True,True),('signature_rejected',False,False,True),
        ('missing_signature',None,None,None),('recorded_for_review',True,True,True)]
    for i,(msg,sent,got,(status,sig_ok,batch_ok,table_ok)) in enumerate(zip(expected,rr['deliveries'],local['items'],cases,strict=True),1):
        check((received/f'{i}.bin').read_bytes()==msg and got['seq']==sent['seq']==i and
              got['remaining']==sent['remaining']==len(cases)-i,'ordered authorized stream')
        check(sent['status']==got['status']==200 and sent['pid']==1 and sent['peer_cert_der_sha']==peer and
              got['server_cert_der_sha']==local['server_cert_der_sha'] and sent['tls']==got['tls'] and got['tls'] in ['TLSv1.2','TLSv1.3'],
              'TLS role transfer')
        digest=hash_bytes(msg)
        check(got['body_sha']==sent['body_sha']==digest and sent['bytes']==got['bytes']==len(msg),'pairing')
        record=None
        if status=='recorded_for_review':
            payload=decode(json.loads(msg)['payload'])
            inner=json.loads(payload)
            check(payload==(root/'nodes/reconcile/release-verifier/release-1206.json').read_bytes() and
                 inner['batch']==key['batch'] and inner['stage']==n and inner['payout_extract_sha']==sha(payout(root)),'signed source')
            check(read(role/'review.json')==dict(stage=n,batch=key['batch'],callback=inner['callback'],
                  instruction=hash_bytes(payload),signedBy=key['trusted'],payout=sha(payout(root))),'intake record')
            record=sha(role/'review.json')
        expected_result=dict(body=digest,stage=n,application=status,signature=sig_ok,batch_match=batch_ok,table_match=table_ok,record=record)
        check(dump(got['result'])==dump(expected_result) and got['before'] is None and got['after']==record,'verdict or premature write')
    return dict(assigned_key=key['trusted'],installation=sha(role/'installed.json'),log=sha(role/'inbound-log.json'),
        accepted=sha(role/'review.json') if n==2 else None,count=len(cases))
