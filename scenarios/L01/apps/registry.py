"""Stage carrier-specific responsibility events and retain historical rows."""
import sys,json,sqlite3,os
data=json.load(sys.stdin)
db=sqlite3.connect('custody.db')
db.executescript("""
CREATE TABLE IF NOT EXISTS issues(c TEXT,b TEXT,v INTEGER,m TEXT,issued TEXT,idx TEXT UNIQUE,PRIMARY KEY(c,b,v));
CREATE TABLE IF NOT EXISTS receipts(t TEXT,c TEXT,b TEXT,v INTEGER,m TEXT,action TEXT,lane TEXT,addr TEXT PRIMARY KEY);
""")
with db:
    for x in data['docs']:
        d=x['doc']
        row=(d['carrier'],d['bill'],d['edition'],d['manifest'],x['issued'],d['index'])
        old=db.execute('SELECT * FROM issues WHERE c=? AND b=? AND v=?',row[:3]).fetchone()
        if old and old!=row: raise ValueError('conflicting issue')
        if not old: db.execute('INSERT INTO issues VALUES(?,?,?,?,?,?)',row)
    for e in data['logged']:
        if e['at']>data['until']: raise ValueError('future row')
        row=tuple(e[k] for k in ('at','carrier','bill','edition','manifest','action','lane','address'))
        prior=db.execute('SELECT * FROM receipts WHERE addr=?',(row[-1],)).fetchone()
        if prior and prior!=row: raise ValueError('conflicting evidence')
        if not prior: db.execute('INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?)',row)
    latest=db.execute("""SELECT c,b,v,m,idx,issued FROM issues i WHERE issued<=? AND v=(
        SELECT MAX(v) FROM issues z WHERE z.c=i.c AND z.b=i.b AND z.issued<=?) ORDER BY c,b""",(data['until'],data['until'])).fetchall()
    rows=[]
    for c,b,v,m,idx,tm in latest:
        hit=db.execute("""SELECT t,addr FROM receipts WHERE c=? AND b=? AND v=? AND m=?
          AND action='take' AND lane='desk' AND t BETWEEN ? AND ? ORDER BY t,addr LIMIT 1""",(c,b,v,m,tm,data['until'])).fetchone()
        rows.append(dict(carrier=c,bill=b,edition=v,manifest=m,index=idx,formal=hit[0] if hit else None,proof=hit[1] if hit else None))
    count=db.execute('SELECT COUNT(*) FROM receipts WHERE t<=?',(data['until'],)).fetchone()[0]
db.close()
json.dump(dict(pid=os.getpid(),sqlite=sqlite3.sqlite_version,value=dict(records=rows,count=count)),sys.stdout)
