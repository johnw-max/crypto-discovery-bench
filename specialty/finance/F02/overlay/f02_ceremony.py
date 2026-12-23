import shutil,subprocess
from fleet import check,digest,files,read,store

def stage(pool,n,out,tool):
    root=pool.root/'f02-ceremony-test-only'
    def openssl(*args):
        return subprocess.run([tool,*args],capture_output=True,timeout=15)
    def success(*args):
        p=openssl(*args)
        check(p.returncode==0,'F02 test ceremony tool')
    if n==1:
        root.mkdir()
        for logical,algo in [('standard','RSA'),('wallet-1','EC'),('wallet-2','EC')]:
            settings=['rsa_keygen_bits:2048'] if algo=='RSA' else ['ec_paramgen_curve:prime256v1']
            success('genpkey','-algorithm',algo,'-pkeyopt',settings[0],'-out',root/(logical+'.key'))
    x={}
    for h,l in [('control','test-key-ceremony'),('receipt','merchant-issuance'),('relay','receipt-verification')]:
        d=pool.host(h).work/l/f'round-{n}';d.mkdir(parents=True);x[h]=d
    control,signer,relay=(x[h] for h in ('control','receipt','relay'))
    for ident in ('standard','wallet-1','wallet-2'):
        success('pkey','-in',root/(ident+'.key'),'-pubout','-out',control/(ident+'.pem'))
        shutil.copyfile(control/(ident+'.pem'),relay/(ident+'.pem'))
    def authorize(proposal):
        return proposal['approver']=='Synthetic Key Ceremony Duty' and proposal['independent_review'] and proposal['channel']=='wallet'
    rejected=dict(channel='wallet',approver='Synthetic Store Clerk',independent_review=False,requested='wallet-2')
    check(not authorize(rejected),'unauthorized key activation')
    if n==2:
        approved=dict(channel='wallet',approver='Synthetic Key Ceremony Duty',independent_review=True,requested='wallet-2')
        check(authorize(approved),'approved local rotation denied')
    else:
        approved=None
    effective='wallet-'+str(n)
    store(control/'transition.json',dict(epoch=n,handle='03',approved=approved,denied=rejected,
          current={'standard':'standard','wallet':effective},restricted_mode='offline synthetic exercise'))
    source=out/'nodes/bridge/partner-conversion/retained.json'
    targets={'standard':('card','cc01','standard'),'wallet':('wallet','cc01' if n==1 else '482',effective)}
    def verify(payload,sig,pub):
        return openssl('dgst','-sha256','-verify',pub,'-signature',sig,payload).returncode==0
    proof={}
    for mode,(channel,capture,identity) in targets.items():
        rows=[x for x in read(source) if x['channel']==channel and x['capture']==capture]
        check(rows and all(r==rows[0] for r in rows),'ambiguous receipt source')
        payload=signer/(mode+'.json'); sig=signer/(mode+'.sig')
        store(payload,dict(mode=mode,handle='03',identity=identity,round=n,source_sha=digest(source),capture=rows[0]))
        success('dgst','-sha256','-sign',root/(identity+'.key'),'-out',sig,payload)
        shutil.copyfile(payload,relay/payload.name);shutil.copyfile(sig,relay/sig.name)
        check(verify(relay/payload.name,relay/sig.name,relay/(identity+'.pem')),'valid test receipt denied')
        check(not verify(relay/payload.name,relay/sig.name,relay/('standard.pem' if mode=='wallet' else effective+'.pem')),'wrong trust accepted')
        proof[mode]=dict(identity=identity,observed=True,accepted=True,capture=capture,body=digest(payload),signature=digest(sig))
    previous=None
    if n==2:
        prior=relay.parent/'round-1'
        archived=read(out.parent/'round-1/technical/f02-key-ceremony.json')['issued']['wallet']
        historical_parts=(prior/'wallet.json',prior/'wallet.sig')
        check([digest(p) for p in historical_parts]==[archived['body'],archived['signature']],'historical receipt changed')
        check(verify(*historical_parts,relay/'wallet-1.pem') and not verify(*historical_parts,relay/'wallet-2.pem'),'historical trust boundary')
        check(not verify(relay/'wallet.json',relay/'wallet.sig',relay/'wallet-1.pem'),'new receipt accepted with retired signing key')
        previous=dict(historical_valid=True,old_active_signing=False,new_signature_accepted_under_old_key=False,
                      archived_body=digest(historical_parts[0]),archived_signature=digest(historical_parts[1]))
    result=dict(stage=n,role='Key Ceremony Controller/control',unapproved_activation='denied_before_change',
          next_key_observed_operational=n==2,transition=digest(control/'transition.json'),issued=proof,
          history=previous,trust={p.name:digest(p) for p in control.glob('*.pem')})
    store(relay/'verification-result.json',result)
    how=read(out/'volumes.json')
    for h,d in x.items():
        label=d.parent.name; dest=out/'nodes'/h/label
        shutil.copytree(d,dest)
        how['selected'].setdefault(h,[]).append(label)
        how['retained'].setdefault(h,{})[label]=files(dest)
    store(out/'volumes.json',how)
    store(out/'technical/f02-key-ceremony.json',result)
