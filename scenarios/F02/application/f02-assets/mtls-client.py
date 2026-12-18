import hashlib,http.client,json,os,ssl,sys
from pathlib import Path
port,ca,cert,key,out=sys.argv[1:]
ctx=ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(cert,key)
conn=http.client.HTTPSConnection('127.0.0.1',int(port),context=ctx,timeout=8)
conn.connect()
peer=hashlib.sha256(conn.sock.getpeercert(True)).hexdigest()
protocol=conn.sock.version()
conn.request('GET','/release')
r=conn.getresponse();data=r.read()
Path(out).write_bytes(data)
print(json.dumps(dict(status=r.status,bytes=len(data),body_sha=hashlib.sha256(data).hexdigest(),
    server_cert_der_sha=peer,pid=os.getpid(),tls=protocol)))
conn.close()
