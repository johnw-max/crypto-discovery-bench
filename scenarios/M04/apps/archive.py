"""Compare documents and duplicate index rows without access to the original writer."""
import sqlite3,sys,json,os,hashlib,collections,pathlib
x=json.load(sys.stdin)
path=pathlib.Path('archive.db')
if hashlib.sha256(path.read_bytes()).hexdigest()!=x['checkpoint']:raise ValueError('wrong checkpoint')
db=sqlite3.connect('file:archive.db?mode=ro&immutable=1',uri=True)
awards=db.execute('SELECT * FROM awards ORDER BY day,slot,contract').fetchall()
index=db.execute('SELECT * FROM once_only ORDER BY day,slot,ref').fetchall()
db.close()
def difference(base,actual):
    a=collections.Counter(map(tuple,base));b=collections.Counter(map(tuple,actual))
    return sum((a-b).values()),sum((b-a).values())
lost,extraAward=difference(awards,x['awards'])
missing,duplicate=difference(index,x['index'])
quantity=sum(row[3] for row in x['index'])
agreed=quantity==sum(row[5] for row in awards)
ok=not(lost or extraAward or duplicate or missing) and agreed and 0<=x['elapsed']<=x['limit']
json.dump(dict(pid=os.getpid(),result=dict(lost=lost,extraAward=extraAward,missing=missing,duplicate=duplicate,agreed=agreed,
    qualifies=ok,automaticReopen=False)),sys.stdout)
