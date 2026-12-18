"""Synthetic share register, integer units. Carry is only a per-batch observation."""
import json,sys,os,sqlite3,hashlib
p=json.load(sys.stdin)
page=p['page']
fp=hashlib.sha256(json.dumps(page,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
if fp!=p['fingerprint']: raise ValueError('fingerprint')
db=sqlite3.connect('journal.db')
db.executescript("""CREATE TABLE IF NOT EXISTS batches(batch TEXT PRIMARY KEY, fp TEXT);
CREATE TABLE IF NOT EXISTS items(batch TEXT, line INTEGER, merchant TEXT, units INTEGER, PRIMARY KEY(batch,line));""")
with db:
    old=db.execute('SELECT fp FROM batches WHERE batch=?',(page['batch'],)).fetchone()
    if old and old[0]!=fp:raise ValueError('changed batch')
    if not old:
        db.execute('INSERT INTO batches VALUES(?,?)',(page['batch'],fp))
        for k,x in enumerate(page['postings']):
            if type(x['amount']) is not int or not x['merchant']:raise ValueError('bad item')
            db.execute('INSERT INTO items VALUES(?,?,?,?)',(page['batch'],k,x['merchant'],x['amount']))
    rows=[dict(merchant=m,debit=debit,credit=credit,count=count,send=max(0,net),carry=min(0,net)) for m,debit,credit,count,net in db.execute('SELECT merchant,SUM(MAX(-units,0)),SUM(MAX(units,0)),COUNT(*),SUM(units) FROM items WHERE batch=? GROUP BY merchant ORDER BY merchant',(page['batch'],))]
db.close()
json.dump(dict(pid=os.getpid(),value=dict(batch=page['batch'],fp=fp,rows=rows,net=sum(x['credit']-x['debit'] for x in rows),positive=sum(x['send'] for x in rows),inserted=not old)),sys.stdout)
