import json,sys,os,hashlib,pathlib,base64
p=json.load(sys.stdin)
saved=[]
for row in p['rows']:
    if row['action']!='filed':continue
    reports=[x for x in p['issued'] if x['row']['batch']==row['batch']]
    if len(reports)!=1: raise ValueError('uniqueness')
    original=reports[0]
    stamps=[x for x in p['recorded'] if all(x['row'][k]==original['row'][k] for k in ('batch','digest','scope','version'))]
    if len(stamps)!=1 or hashlib.sha256(base64.b64decode(original['proof']['body'])).hexdigest()!=row['report']: raise ValueError('retention')
    blob=json.dumps(dict(original=original,time=stamps[0],row=row),ensure_ascii=False,separators=(',',':')).encode()
    address=hashlib.sha256(blob).hexdigest()
    path=pathlib.Path(address+'.record')
    with path.open('xb') as f:f.write(blob)
    if path.read_bytes()!=blob:raise ValueError('restore')
    saved.append(address)
json.dump(dict(pid=os.getpid(),saved=saved),sys.stdout)
