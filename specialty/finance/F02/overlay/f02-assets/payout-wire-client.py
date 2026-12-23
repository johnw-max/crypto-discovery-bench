import hashlib,http.client,json,os,ssl,sys
from pathlib import Path
endpoint,cert,out=sys.argv[1:]
ctx=ssl.create_default_context(cafile=cert)
results=[]
for mode in ('without_fixture_credential','fixture_receiver'):
    conn=http.client.HTTPSConnection('127.0.0.1',int(endpoint),timeout=8,context=ctx)
    conn.connect()
    tls=conn.sock.version()
    leaf=hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
    headers={}
    if mode=='fixture_receiver':headers['Authorization']='Bearer '+os.environ['F02_RELEASE_WIRE_TOKEN']
    conn.request('GET','/release',headers=headers)
    resp=conn.getresponse();body=resp.read()
    results.append(dict(mode=mode,status=resp.status,bytes=len(body),body_sha=hashlib.sha256(body).hexdigest(),peer_leaf_der_sha=leaf,tls=tls,pid=os.getpid()))
    if mode=='fixture_receiver':Path(out).write_bytes(body)
    conn.close()
print(json.dumps(results))
