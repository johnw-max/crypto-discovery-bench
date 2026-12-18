import argparse, json, sqlite3
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('db',type=Path)
p.add_argument('event')
p.add_argument('cents',type=int)
a=p.parse_args()
if a.cents <= 0:
    p.error('credit must be positive')
db=sqlite3.connect(a.db)
with db:
    db.execute('CREATE TABLE IF NOT EXISTS postings (event TEXT PRIMARY KEY, cents INTEGER NOT NULL CHECK(cents>0))')
    db.execute('BEGIN IMMEDIATE')
    prior=db.execute('SELECT cents FROM postings WHERE event=?',(a.event,)).fetchone()
    if prior is None:
        db.execute('INSERT INTO postings VALUES (?,?)',(a.event,a.cents))
        state='applied'
    elif prior[0] == a.cents:
        state='duplicate_ignored'
    else:
        state='conflicting_duplicate_rejected'
    count, total=db.execute('SELECT COUNT(*),COALESCE(SUM(cents),0) FROM postings').fetchone()
print(json.dumps(dict(role='bank-a-deposit-ledger',event=a.event,state=state,postings=count,balance_cents=10000+total)))
