import csv, hashlib, json, sys
from pathlib import Path
root=Path.cwd()
payout={}
with (root/'payout.csv').open() as f:
    for r in csv.DictReader(f):
        key=r['merchant'],r['channel'],r['capture']
        if key in payout: raise ValueError('duplicate payout input')
        payout[key]=int(r['net_cents'])
seen={}; conflict=set(); duplicates=0
fields='merchant channel capture gross_cents status'.split()
with (root/'capture-export.csv').open() as f:
    for r in csv.DictReader(f):
        assert hashlib.sha256('|'.join(r[k] for k in fields).encode()).hexdigest()==r['digest']
        key=tuple(r[k] for k in fields[:3])
        if key in seen:
            if seen[key]==r['digest']: duplicates+=1
            else: conflict.add(key)
        else: seen[key]=r['digest']
matched=sorted(set(payout)&set(seen)-conflict)
print(json.dumps(dict(role='merchant-reconciliation',unique_captures=len(seen),
    duplicate_rows=duplicates,held_conflicting=[list(k) for k in sorted(conflict)],
    pending_capture=[list(k) for k in sorted(set(payout)-set(seen))],
    matched=[list(k) for k in matched],total_matched_net_cents=sum(payout[k] for k in matched))))
