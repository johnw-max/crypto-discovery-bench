"""Tariff lines are fresh synthetic splits. No subscriber, dialled number or location."""
import json
def events(source):
    records=json.loads((source/'business/inputs.json').read_bytes())
    return [{'kind':'statement','batch':b,'contract':c,'currency':u,'local':a} for b,c,u,a in records['batches']]
def emit(source,dest):
    dest.mkdir(parents=True,exist_ok=False)
    (dest/'events.json').write_bytes(json.dumps(events(source),separators=(',',':')).encode())
def traffic():
    return dict(lines=[
        ['H',91,'02:20','H-122','H01','CRD',19,100],
        ['H',92,'02:53','H-122','H01','CRD',12,90],
        ['T',91,'02:50','T-122','T01','CRD',13,20],
        ['T',92,'03:02','T-122','T01','CRD',1,241]],
        dispatch={'["H-122","H01","CRD"]':'03:05','["T-122","T01","CRD"]':'03:09'})
def replies(source,n):
    timings=[('home-clearing',-1,'03:14'),('home-intake',0,'03:12'),('transit-clearing',0,'03:14')]
    data=json.loads((source/'business/inputs.json').read_bytes())['messages']
    if len(data)!=len(timings):raise ValueError('reply calendar')
    return [dict(network=entry[1][:1],channel='settlement',day=day,at=at,row=entry,issuer=who)
            for entry,(who,day,at) in zip(data,timings) if day<0 or n==2]
