"""Read only the desk's current synthetic document register."""
import hashlib, json, os, sys
payload=json.load(sys.stdin)
required={'n586':('continuous','production'),'n495':('witness','production'),'n779':('witness','lab')}
desk=payload['desk']
items=[]
for r in payload['reports']:
    if (r['process'],r['scope'])!=required[desk] or r['started']>payload['at']:
        raise ValueError('outside desk')
    ref=[r[x] for x in ('batch','digest','version','scope','signer','process','started')]
    addr=hashlib.sha384(json.dumps(ref,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    items.append(dict(ref=ref,address=addr))
json.dump(dict(pid=os.getpid(),desk=desk,items=items),sys.stdout)
