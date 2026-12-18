"""Append a documentary award and its unique index atomically. Never send a message."""
import json, sqlite3, sys, os, hashlib
p=json.load(sys.stdin)
db=sqlite3.connect('entries.db')
db.executescript("""CREATE TABLE IF NOT EXISTS awards(day TEXT,slot TEXT,contract TEXT,offer TEXT,receipt TEXT UNIQUE,units INTEGER,bid TEXT,returnHash TEXT,anchor TEXT,PRIMARY KEY(day,slot,contract));
CREATE TABLE IF NOT EXISTS once_only(day TEXT,slot TEXT,ref TEXT,units INTEGER,seal TEXT,offer TEXT,PRIMARY KEY(day,slot,ref));""")
def snapshot():
    return {'awards':[list(r) for r in db.execute('SELECT * FROM awards ORDER BY day,slot,contract')],
            'index':[list(r) for r in db.execute('SELECT * FROM once_only ORDER BY day,slot,ref')]}
before=snapshot()
outcome='no-entry'
with db:
    if p['decision']['status']=='confirmed':
        d=p['decision']['award']
        rows=p['intake']['unique']
        if d['units']!=sum(x['units'] for x in rows) or not p['intake']['eligible']:raise ValueError('audit mismatch')
        group=(d['day'],d['slot'],d['contract'])
        params=(*group,d['offer'],d['receipt'],d['units'],d['bid'],d['returnHash'])
        old=db.execute('SELECT * FROM awards WHERE day=? AND slot=? AND contract=?',group).fetchone()
        if old:outcome='repeat' if old[:-1]==params else 'need-cancellation'
        elif db.execute('SELECT * FROM awards WHERE receipt=?',(d['receipt'],)).fetchone():outcome='receipt-in-use'
        else:
            db.execute('INSERT INTO awards VALUES(?,?,?,?,?,?,?,?,?)',(*params,p['anchor']))
            for x in rows:db.execute('INSERT INTO once_only VALUES(?,?,?,?,?,?)',(d['day'],d['slot'],x['ref'],x['units'],x['seal'],d['offer']))
            outcome='filed'
after=snapshot()
if p['checkpoint']:
    copy=sqlite3.connect('archive.db')
    db.backup(copy)
    copy.close()
db.close()
json.dump(dict(pid=os.getpid(),result=dict(before=before,after=after,action=outcome)),sys.stdout)
