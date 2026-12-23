import shutil
from fleet import ROOT, files, read, store
def stage(pool,n,out,node):
    active='green' if n==1 else 'blue'
    names={'blue':'checkout-blue.mjs','green':'checkout-green.py'}
    dirs={}
    for side,script in names.items():
        base=pool.host(side).work/'web-checkout'/f'round-{n}';base.mkdir(parents=True)
        dirs[side]=base
        repo=out.parent/'repos'/side/'checkout'
        repo.mkdir(parents=True,exist_ok=True)
        src=ROOT/'f02-assets'/script
        if n==1:shutil.copyfile(src,repo/script)
        shutil.copyfile(src,base/script)
        store(base/'duty-config.json',dict(side=side,active=side==active,
              scope='F02 green trial / blue fallback synthetic exercise',
              status='green_trial_before_withdrawal' if n==1 else 'green_trial_withdrawn_blue_resumed'))
    x=[dict(id='synthetic-web-order-01',merchant='north-shop',cents=1750,payment_class='wallet')]
    if n==2:x.append(dict(id='synthetic-web-order-02',merchant='north-shop',cents=1900,payment_class='wallet'))
    # Input staging only. The actual HTTPS receivers invoke both applications.
    vols=read(out/"volumes.json")
    for side,base in dirs.items():
        for i,order in enumerate(x,1):store(base/f"checkout-input-{i}.json",order)
        area="web-checkout"
        archive=out/"nodes"/side/area
        shutil.copytree(base,archive)
        vols["selected"].setdefault(side,[]).append(area)
        vols["retained"].setdefault(side,{})[area]=files(archive)
    store(out/"volumes.json",vols)
