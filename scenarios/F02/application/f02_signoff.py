import shutil,subprocess
from fleet import ROOT, check,digest,files,read,store

def invoke(tool, args):
    return subprocess.run([tool,*args],capture_output=True,timeout=20)
def run(tool,*args):
    p=invoke(tool,args)
    check(p.returncode==0,'F02 installed signoff command failed: '+str(p.stderr[:200]))
    return p
def pss(tool, mode, key, payload, signature):
    args=['pkeyutl','-'+mode,'-inkey',str(key),'-in',str(payload),'-rawin','-digest','sha256',
          '-pkeyopt','rsa_padding_mode:pss','-pkeyopt','rsa_pss_saltlen:digest']
    args+=['-pubin','-sigfile',str(signature)] if mode=='verify' else ['-out',str(signature)]
    return invoke(tool,args)

def stage(pool,n,out,tool):
    state=read(out/'technical/f02-merchant-handoff.json')
    result=read(out/'exchange/result.json')
    check(state['stage']==n and state['batch']==result['batch']=='1206','F02 release identity')
    secure=pool.root/'f02-signoff-ephemeral'
    active=secure/'release.key'
    preview=secure/'preview.key'
    if n==1:
        secure.mkdir()
        run(tool,'genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',active)
        run(tool,'genpkey','-algorithm','ED25519','-out',preview)
    x={}
    for host,name in [('clearing','release-signoff'),('reconcile','release-verifier'),('receipt','disabled-preview')]:
        d=pool.host(host).work/name/f'round-{n}'
        d.mkdir(parents=True)
        x[host]=d
    c,v,p=(x[h] for h in ('clearing','reconcile','receipt'))
    run(tool,'pkey','-in',active,'-pubout','-out',c/'release-public.pem')
    shutil.copyfile(c/'release-public.pem',v/'trusted-clearing-public.pem')
    run(tool,'pkey','-in',preview,'-pubout','-out',p/'preview-public.pem')
    store(p/'provider-config.json',dict(type='Ed25519',enabled=False,scope='sample signoff pilot preview, not production verifier'))
    store(c/'signer-config.json',dict(type='RSA-PSS-SHA256',scope='batch release signoff only'))
    status=dict(stage=n,batch='1206',callback='482',callback_state=state['callback_state'],release='held',
                active_public_sha=digest(c/'release-public.pem'),preview_public_sha=digest(p/'preview-public.pem'),
                payout_extract_sha=state['payout_sha'],source_exchange_sha=digest(out/'exchange/result.json'),
                release_sign_attempts=0,preview_sign_attempts=0)
    if n==2:
        check(result['desk_state']=='ready_for_clearing_review' and state['callback_state']=='verified_in_window' and
              state['actual_wallet_arrival'] is not None and not state['result']['pending_capture'],'pending release prerequisites')
        payload=c/'release-1206.json'
        signature=c/'release-1206.sig'
        store(payload,dict(stage=n,batch='1206',release_signature_suite='RSA-PSS-SHA256',callback='482',
                           callback_reference=state['callback_reference'],clearing_exchange_sha=status['source_exchange_sha'],
                           wallet_received_sha=state['actual_wallet_arrival'],payout_extract_sha=state['payout_sha']))
        check(pss(tool,'sign',active,payload,signature).returncode==0,'F02 real PSS sign')
        for artifact in (payload,signature):
            shutil.copyfile(artifact,v/artifact.name)
        accepted=pss(tool,'verify',v/'trusted-clearing-public.pem',v/payload.name,v/signature.name).returncode==0
        check(accepted,'independent verifier rejected original')
        changed=secure/'changed.json'
        changed.write_bytes(payload.read_bytes().replace(b'"1206"',b'"1207"'))
        check(changed.read_bytes()!=payload.read_bytes(),'F02 changed-batch control')
        rejected=pss(tool,'verify',v/'trusted-clearing-public.pem',changed,v/signature.name).returncode!=0
        check(rejected,'stale signature accepted a changed batch')
        status.update(release='verified',release_sign_attempts=1,verified_payload_sha=digest(payload),
                      signature_sha=digest(signature),changed_batch_rejected=rejected)
    else:
        check(state['callback_state']=='verification_pending' and state['actual_wallet_arrival'] is None,'F02 hold input')
    store(v/'verification-result.json',status)
    vols=read(out/'volumes.json')
    for h,d in x.items():
        name=d.parent.name
        snapshots=out/'nodes'/h/name
        shutil.copytree(d,snapshots)
        vols['selected'].setdefault(h,[]).append(name)
        vols['retained'].setdefault(h,{})[name]=files(snapshots)
    store(out/'volumes.json',vols)
    store(out/'technical/f02-payout-signoff.json',status)
