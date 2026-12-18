import shutil,subprocess
from fleet import check,digest,files,read,store

def ssl(tool,*args):
    return subprocess.run([tool,*args],capture_output=True,timeout=15)
def stage(pool,n,out,tool):
    x={}
    for host,area in [('review','dispute-original'),('transfer','dispute-handoff'),('vault','historical-disputes')]:
        d=pool.host(host).work/area/f'round-{n}';d.mkdir(parents=True);x[host]=d
    review,transfer,vault=(x[k] for k in ('review','transfer','vault'))
    secret=pool.root/'f02-dispute-ephemeral'
    key=secret/'intake.key'
    if n==1:
        secret.mkdir()
        check(ssl(tool,'genpkey','-algorithm','ED25519','-out',key).returncode==0,'dispute test key generation')
    public=review/'intake-public.pem'
    check(ssl(tool,'pkey','-in',key,'-pubout','-out',public).returncode==0,'dispute public key')
    shutil.copyfile(public,vault/'trusted-intake-public.pem')
    def verifies(payload,sig):
        return ssl(tool,'pkeyutl','-verify','-pubin','-inkey',vault/'trusted-intake-public.pem',
                   '-rawin','-in',payload,'-sigfile',sig).returncode==0
    source=out/'nodes/bridge/partner-conversion/retained.json'
    capture='cc01' if n==1 else '482'
    channel='card' if n==1 else 'wallet'
    candidates=[row for row in read(source) if row['capture']==capture and row['channel']==channel]
    check(candidates and all(r==candidates[0] for r in candidates),'wrong dispute capture')
    p=review/'original.json';s=review/'original.sig'
    store(p,dict(dispute=f'F02-dispute-{n}',round=n,capture=candidates[0],normalized_source_sha=digest(source),
                 marker='synthetic custody drill, not live dispute or payment'))
    check(ssl(tool,'pkeyutl','-sign','-inkey',key,'-rawin','-in',p,'-out',s).returncode==0,'sign dispute')
    for artifact in (p,s):
        shutil.copyfile(artifact,transfer/artifact.name)
    def classify(folder,round_expected):
        payload,sig=folder/'original.json',folder/'original.sig'
        if not payload.is_file() or not sig.is_file():return 'hold_missing_original'
        if not verifies(payload,sig):return 'hold_invalid_origin'
        if read(payload)['round']!=round_expected:return 'hold_wrong_round'
        return 'accepted'
    check(classify(transfer,n)=='accepted','valid transfer not accepted')
    for artifact in (p,s):
        shutil.copyfile(transfer/artifact.name,vault/artifact.name)
    check(classify(vault,n)=='accepted','custody independent readback')
    missing=transfer/'missing-control';missing.mkdir()
    shutil.copyfile(p,missing/p.name)
    check(classify(missing,n)=='hold_missing_original','missing original accepted')
    history=None
    if n==2:
        prior=vault.parent/'round-1'
        expected=read(out.parent/'round-1/technical/f02-dispute-custody.json')
        pre={p.name:digest(p) for p in [prior/'original.json',prior/'original.sig']}
        check(pre==expected['archived_files'],'round-one archive modified')
        wrong=transfer/'wrong-round-control';wrong.mkdir()
        for name in pre:shutil.copyfile(prior/name,wrong/name)
        check(classify(wrong,2)=='hold_wrong_round' and classify(prior,1)=='accepted','foreign round accepted or retained trust lost')
        check({name:digest(prior/name) for name in pre}==pre,'original history overwritten')
        history=dict(prior_still_valid=True,wrong_round='hold_wrong_round',archived_files=pre)
    result=dict(stage=n,role='Audit Evidence Vault/vault',status='accepted',missing_original='hold_missing_original',
                input_source=digest(source),capture=capture,
                archived_files={f.name:digest(f) for f in [vault/'original.json',vault/'original.sig']},history=history)
    store(vault/'custody-result.json',result)
    volumes=read(out/'volumes.json')
    for h,d in x.items():
        name=d.parent.name; target=out/'nodes'/h/name
        shutil.copytree(d,target)
        volumes['selected'].setdefault(h,[]).append(name)
        volumes['retained'].setdefault(h,{})[name]=files(target)
    store(out/'volumes.json',volumes)
    store(out/'technical/f02-dispute-custody.json',result)
