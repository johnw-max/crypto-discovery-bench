import json,sqlite3,sys
from pathlib import Path
root=Path.cwd()
import hashlib,subprocess
def snapshot(name):
    return (root/(name+'.json')).read_bytes()
copies={key:snapshot(key) for key in ('request','route','decision-policy','policy')}
gate=subprocess.run([sys.argv[3],root/'check-duty.mjs','consume',sys.argv[2],sys.argv[4]],cwd=root,
                    check=True,capture_output=True,timeout=10)
decision=json.loads(gate.stdout)
(root/'gate-result.json').write_bytes(gate.stdout)
if not decision.get('eligible') or not decision.get('signed'):
    raise RuntimeError('no duty authorization: '+decision['reason'])
if any(hashlib.sha256(raw).hexdigest()!=decision['inputs'][key] for key,raw in copies.items()):
    raise RuntimeError('changed decision inputs')
r=json.loads(copies['request'])
p=json.loads(copies['route'])
health=decision['health']
assert p['request_id']==r['id']
if health.get(p['primary'])=='available':
    selected=p['primary']
elif health.get(p['fallback'])=='available' and health['local_duty_approved'] is True:
    selected=p['fallback']
else:
    raise RuntimeError('no approved route')
if selected!=decision['permit']:
    raise RuntimeError('channel outside duty authorization')
limit=json.loads(copies['decision-policy'])['maximum_cents']
assert r['cents']>0
db=sqlite3.connect(sys.argv[1])
with db:
    db.execute('CREATE TABLE IF NOT EXISTS approvals (identity TEXT PRIMARY KEY, cents INTEGER NOT NULL, network TEXT NOT NULL)')
    db.execute('BEGIN IMMEDIATE')
    existing=db.execute('SELECT cents,network FROM approvals WHERE identity=?',(r['id'],)).fetchone()
    if existing:
        outcome='duplicate_recorded_no_new_approval' if existing[0]==r['cents'] else 'conflicting_retry_held'
    elif r['cents']<=limit:
        db.execute('INSERT INTO approvals VALUES (?,?,?)',(r['id'],r['cents'],selected))
        outcome='approved_once'
    else:
        outcome='above_limit_held'
    total=db.execute('SELECT COUNT(*) FROM approvals').fetchone()[0]
print(json.dumps(dict(request=r['id'],selected=selected,outcome=outcome,approvals=total,original_route=existing[1] if existing else None)))
