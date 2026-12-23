import json, pathlib, shutil, subprocess, sys, csv
from fleet import ROOT, files, digest, read, store, check
fixtures=ROOT/'f02-assets'

def apply(pool,n,out):
    # Do not infer receipt verification from the payout extract.
    clearing=read(out/'exchange/result.json')
    trace=read(out/'exchange/trace.json')
    check(trace['sender']=='relay' and trace['receiver']=='clearing' and trace['stage']==n and trace['received']['signature_verified'],'F02 callback must be backed by the original verified relay exchange')
    callbacks=[x for x in clearing['dependencies'] if (x['id'],x['channel'],x['queue'])==('482','wallet','south')]
    check(len(callbacks)==1 and clearing['batch']=='1206','F02 clearing identity')
    ready=n==2
    check(callbacks[0]['state']==('verified_in_window' if ready else 'verification_pending'),'F02 native callback state')
    check(clearing['desk_state']==('ready_for_clearing_review' if ready else 'waiting_on_callback'),'F02 desk state')
    # Retain the existing three business/system identities and owners.
    deployed={}
    for host,area in [('metro','terminal-capture'),('wallet','capture-outbox'),('clearing','settlement-payout'),('reconcile','merchant-matching')]:
        work=pool.host(host).work/pathlib.Path(area)/f'round-{n}'
        work.mkdir(parents=True)
        deployed[host]=work
    m,w,c,r=(deployed[h] for h in ('metro','wallet','clearing','reconcile'))
    shutil.copyfile(fixtures/'capture-export.elf',m/'capture-export.elf'); (m/'capture-export.elf').chmod(0o700)
    shutil.copyfile(fixtures/'metro-current.csv',m/'offline-journal.csv')
    shutil.copyfile(fixtures/'clearing-payout.csv',c/'payout.csv')
    shutil.copyfile(fixtures/'reconcile.py',r/'reconcile.py')
    # New bytes depart from the Wallet Intake host in round two, not from reconciliation.
    control=pool.host('wallet').work/'capture-outbox'/f'round-1'
    if ready:
        check(not (control/'arrival.csv').exists(),'F02 baseline already delivered wallet arrival')
        shutil.copyfile(fixtures/'wallet-arrival.csv',w/'arrival.csv')
    else:
        (w/'unavailable.json').write_text('{"state":"not_yet_received"}')
    import f02_returns
    shutil.copyfile(c/'payout.csv',r/'payout.csv')
    f02_returns.run(out,n,w,m,r)
    proc=subprocess.run([m/'capture-export.elf',m/'effective-journal.csv'],cwd=m,check=True,capture_output=True,timeout=15)
    (m/'capture-export.csv').write_bytes(proc.stdout)
    shutil.copyfile(m/'capture-export.csv',r/'capture-export.csv')
    match=subprocess.run([sys.executable,'-I','-B','-X','utf8',r/'reconcile.py'],cwd=r,check=True,capture_output=True,timeout=15)
    (r/'matching-result.json').write_bytes(match.stdout)
    result=read(r/'matching-result.json')
    check(result['duplicate_rows']==1 and result['held_conflicting']==[['south-shop','card','cc99']],'F02 retry and conflict controls')
    check(result['pending_capture']==([] if ready else [['south-shop','wallet','482']]),'F02 wallet handoff matching')
    check(result['total_matched_net_cents']==(9300 if ready else 7350),'F02 payout extract totals')
    volume=read(out/'volumes.json')
    for h,src in deployed.items():
        name=src.parent.name
        dest=out/'nodes'/h/name
        shutil.copytree(src,dest)
        volume['selected'].setdefault(h,[]).append(name)
        volume['retained'].setdefault(h,{})[name]=files(dest)
    store(out/'volumes.json',volume)
    receipt=dict(stage=n,merchant_capture='Store Acceptance / metro', wallet_intake='Wallet and QR Intake / wallet', payout='T+1 Clearing / clearing',
                 reconciler='Merchant Reconciliation / reconcile',batch=clearing['batch'],callback_state=callbacks[0]['state'],
                 callback_reference=callbacks[0]['receipt_reference'],clearing_result=digest(out/'exchange/result.json'),
                 vendor_bin=digest(m/'capture-export.elf'),base_journal=digest(m/'offline-journal.csv'),payout_sha=digest(c/'payout.csv'),
                 actual_wallet_arrival=digest(m/'forwarded-wallet.csv') if (m/'forwarded-wallet.csv').is_file() else None,result=result)
    store(out/'technical/f02-merchant-handoff.json',receipt)
