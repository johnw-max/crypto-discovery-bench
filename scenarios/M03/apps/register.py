"""Record the observed entry separately from eligibility to file it."""
import json,sys,os,sqlite3,hashlib
p=json.load(sys.stdin)
at,policy=p['at'],p['policy']
marks=[item['row'] for item in p['stamps']]
rows=[]
db=sqlite3.connect('receipts.sqlite')
db.execute('CREATE TABLE IF NOT EXISTS receipts(batch TEXT PRIMARY KEY, report TEXT, stamp TEXT, released TEXT, receipt TEXT)')
def same(a,b):
    return all(a[k]==b[k] for k in ('batch','digest','version','scope'))
with db:
    for proof in p['reports']:
        item=proof['row']
        if item['scope']!='production' or item['started']>at or proof['label']!=item['signer']: raise ValueError('scope')
        witness=item['process']=='witness'
        marks_for_item=[(k,s) for k,s in enumerate(marks) if same(s,item) and s['authority']==policy['time_authority'] and s['state']=='registered' and item['started']<=s['at']<=at]
        events=sorted([e for e in p['deliveries'] if e['batch']==item['batch'] and item['started']<=e['at']<=at],key=lambda d:d['at'])
        event=events[-1] if events else None
        released=bool(event and event['entry']=='released')
        moment=event['at'] if released else at
        meets_time=len(marks_for_item)==1 and marks_for_item[0][1]['at']<=moment
        permit=policy['permit']
        legacy=policy['unmodified']
        if witness:
            authorized=item['signer']==legacy['signer'] and item['process']==legacy['process']
        else:
            authorized=all(permit[k]==item[k] for k in ('batch','scope','signer')) and permit['start']<=item['started']<=moment<permit['end'] and p['mandate']==permit
        matched=[r for r in p['receipts'] if same(r,item) and r['report']==proof['payload'] and item['started']<=r['at']<=moment]
        received=witness and len(matched)==1 and event and matched[0].get('ref') not in ('',None,'missing') and event.get('customer_receipt')==matched[0]['ref']
        needs_receipt=witness and policy['witness_receipt_required']
        gaps=[]
        if not authorized:gaps.append('authority')
        if not meets_time:gaps.append('registered-time')
        if needs_receipt and not received:gaps.append('customer-proof')
        if not released:gaps.append('release-entry')
        action='retain'
        if not gaps:
            stamp=p['stamps'][marks_for_item[0][0]]['signature']
            row=(item['batch'],proof['payload'],stamp,moment,matched[0]['ref'] if needs_receipt else None)
            old=db.execute('SELECT * FROM receipts WHERE batch=?',row[:1]).fetchone()
            if old is None:
                db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',row)
                action='filed'
            else:action='repeat' if old==row else 'contradiction'
        rows.append(dict(batch=item['batch'],event=event,observedRelease=released,stampMatches=len(marks_for_item),timeReady=meets_time,authorization=authorized,customer=('matched' if received else 'absent') if needs_receipt else 'not-required',gaps=gaps,action=action,report=proof['payload'],sourceHash=p['anchor']))
    entries=db.execute('SELECT * FROM receipts ORDER BY batch').fetchall()
db.close()
json.dump(dict(pid=os.getpid(),rows=rows,entries=entries),sys.stdout)
