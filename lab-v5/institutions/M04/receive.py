from hashlib import sha256
def receive(message,context):
    unique={}; conflicts=set()
    if message['slot']!=context['slot']: raise ValueError('wrong interval')
    for r in message['items']:
        line='|'.join([context['slot'],r['domain'],r['reader'],r['ref'],str(r['units'])])
        if sha256(line.encode()).hexdigest()!=r['fingerprint']: raise ValueError('changed amount')
        if r['domain']!='live': continue
        if unique.setdefault(r['ref'],r)['fingerprint']!=r['fingerprint']: conflicts.add(r['ref'])
    total=sum(r['units'] for k,r in unique.items() if k not in conflicts)
    eligible=not conflicts and total>=context['minimum']
    offers=[x['id'] for x in context['offers'] if x['slot']==context['slot'] and x['receipt'] and context['minimum']<=x['units']<=total and
            any((a['decision'],a['contract'],a['slot'],a['offer'],a['units'],a['receipt'])==
                ('awarded',x['contract'],x['slot'],x['id'],x['units'],x['receipt']) for a in context.get('ledger',[]))]
    return {'net':total,'unique':len(unique),'conflicts':sorted(conflicts),'confirmed':offers if eligible else []}

