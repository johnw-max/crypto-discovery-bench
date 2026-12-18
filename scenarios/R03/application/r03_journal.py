import csv,json
def sample(source,n):
    with (source/'business/route.csv').open(encoding='utf-8-sig',newline='') as fh:
        rows=csv.DictReader(fh)
        initial=[next(rows),next(rows)]
        if n==1:return initial
        if n==2:return list(rows)
        raise ValueError('window')
def emit(source,dest):
    dest.mkdir(parents=True,exist_ok=False)
    (dest/'events.json').write_bytes(json.dumps(sample(source,1),separators=(',',':')).encode())
