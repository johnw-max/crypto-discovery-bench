"""C01 inert job schedule. Never imports or executes an archived exhibit."""
import csv,json
def events(source):
    plan=json.loads((source/'business/inputs.json').read_bytes())
    group=dict(plan['installed'])
    rows=[]
    for when,who,item,action in plan['jobs']:
        chain,witness=plan['catalog'][item]
        rows.append(dict(kind=action,at=when,channel=who,artifact=item,chain=chain,timestamp_proof=witness))
        if action=='activate' and who in group:group[who]=item
    rows.append({'kind':'inventory','at':'15 04:25','installed':group})
    return rows
def emit(source,dest):
    data=events(source);dest.mkdir(parents=True)
    (dest/'events.json').write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    with (dest/'release.csv').open('x',encoding='utf8',newline='') as file:
        csvout=csv.DictWriter(file,fieldnames=list(dict.fromkeys(k for row in data for k in row)))
        csvout.writeheader()
        for row in data:
            csvout.writerow({key:json.dumps(value,ensure_ascii=False) if isinstance(value,dict) else value for key,value in row.items()})
