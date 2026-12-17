import hashlib, json
def receive(message,context):
    records=[]
    for row in message['runs']:
        encoded=json.dumps(row['entry'],separators=(',',':'),ensure_ascii=False).encode()
        if hashlib.sha384(encoded).hexdigest()!=row['address']: raise ValueError('report changed')
        batch,digest,revision,scope,signer,process,started=row['entry']
        if scope!='production': continue
        marks=[x for x in context['stamps'] if [x['batch'],x['digest'],x['version'],x['scope']]==[batch,digest,revision,scope]
               and x['authority']==context['authority'] and x['at']>=started and x['state']=='registered']
        dispatch=[x for x in context['deliveries'] if x['batch']==batch]
        records.append(dict(batch=batch,timestamp=len(marks)==1,entry=dispatch[-1]['entry'] if dispatch else None,
          customer=dispatch[-1]['customer_receipt'] if dispatch and process=='witness' else None))
    return {'production':records}

