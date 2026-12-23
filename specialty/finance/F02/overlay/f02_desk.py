import csv,hashlib,os,secrets,shutil,subprocess
from fleet import ROOT,check,digest,files,read,store

def stage(pool,n,out,node):
    desk=pool.host('desk').work/'merchant-access'/f'round-{n}'
    desk.mkdir(parents=True)
    executable=desk/'desk-query.mjs'
    shutil.copyfile(ROOT/'f02-assets'/executable.name,executable)
    repo=out.parent/'repos/desk/merchant-access'
    repo.mkdir(parents=True,exist_ok=True)
    if n==1:shutil.copyfile(executable,repo/executable.name)
    signature=read(out/'technical/f02-payout-signoff.json')
    matcher=read(out/'technical/f02-merchant-handoff.json')
    source=out/'nodes/clearing/settlement-payout/payout.csv'
    check(signature['payout_extract_sha']==matcher['payout_sha']==digest(source),'payout source changed')
    target=out/'nodes/reconcile/release-verifier'
    check(signature==read(target/'verification-result.json'),'missing independent signoff evidence')
    granted=signature['release']=='verified'
    release_ref=None
    if granted:
        signed=target/'release-1206.json'
        check(signature['verified_payload_sha']==digest(signed) and signature['signature_sha']==digest(target/'release-1206.sig'),'wrong verified release')
        check(read(signed)['payout_extract_sha']==digest(source),'release does not authorize this extract')
        release_ref=signature['verified_payload_sha']
    allowed={tuple(x) for x in matcher['result']['matched']}
    merchants={}
    with source.open(encoding='utf-8',newline='') as stream:
        for x in csv.DictReader(stream):
            k=(x['merchant'],x['channel'],x['capture'])
            if k in allowed:
                m=merchants.setdefault(k[0],dict(net_cents=0,settlement_date='2026-12-07'))
                m['net_cents']+=int(x['net_cents'])
    payout=desk/'scoped-payout.json'
    store(payout,dict(release_state=signature['release'],verified_release_digest=release_ref,merchants=merchants))
    accounts={'north-enrolled':'north-shop','south-enrolled':'south-shop'}
    token={i:secrets.token_hex(24) for i in accounts}
    roster=desk/'synthetic-enrollment.json'
    store(roster,dict(owners=accounts,sessions={k:hashlib.sha256(v.encode()).hexdigest() for k,v in token.items()}))
    requests=[
      ('public',None,None,None),
      ('north-own','north-enrolled','north-shop',token['north-enrolled']),
      ('south-own','south-enrolled','south-shop',token['south-enrolled']),
      ('north-other','north-enrolled','south-shop',token['north-enrolled']),
    ]
    outcomes={}
    for label,a,m,cap in requests:
        request=desk/(label+'-query.json')
        store(request,dict(account=a,merchant=m))
        env=os.environ.copy()
        env.pop('F02_DESK_TEST_SESSION',None)
        if cap:env['F02_DESK_TEST_SESSION']=cap
        p=subprocess.run([node,executable,request,roster,payout],cwd=desk,env=env,capture_output=True,check=True,timeout=10)
        result=desk/(label+'-result.json')
        result.write_bytes(p.stdout)
        outcomes[label]=read(result)
    check(outcomes['public']['status']=='public_guide' and outcomes['north-other']=={'status':'merchant_scope_denied'},'public/cross account isolation failed')
    visible={'net_cents','settlement_date','release_ref'}
    for i in ('public','north-other'):
        check(not visible&outcomes[i].keys(),'unauthorized private fields')
    for label,m in [('north-own','north-shop'),('south-own','south-shop')]:
        answer=outcomes[label]
        if granted:
            check(answer['status']=='payout_available' and answer['merchant']==m and answer['net_cents']==merchants[m]['net_cents'] and answer['release_ref']==release_ref,'own merchant payout diverged')
        else:
            check(answer=={'status':'settlement_pending','merchant':m},'unreleased payout exposed')
    # Actual app receipts for four executed cases; do not imply other accounts were contacted.
    archive=out/'nodes/desk/merchant-access'
    shutil.copytree(desk,archive)
    vol=read(out/'volumes.json')
    vol['selected'].setdefault('desk',[]).append('merchant-access')
    vol['retained'].setdefault('desk',{})['merchant-access']=files(archive)
    store(out/'volumes.json',vol)
    store(out/'technical/f02-service-desk.json',dict(round=n,role='Merchant Service Desk / desk (amended CMDB)',
          executed=outcomes,unobserved='all other users outside these four queries; no inferred refusal',source_payout=digest(source),
          verified_release=release_ref,app_source=digest(executable),query_transport='isolated local processes; legacy TLS target not used for these app queries'))
