import base64,hashlib,http.client,json,os,ssl,sys
from pathlib import Path
sys.path.insert(0,'/stage')
from f02_boundary import process_identity
identity=process_identity(sys.argv[-1])
sys.argv.pop()
port,ca,cert,key,out=sys.argv[1:]
ctx=ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(cert,key)
import socket
try:
    with socket.create_connection(('clearing',8444),timeout=3):closed='unexpected_listener'
except ConnectionRefusedError:
    closed='observed_tcp_refused'
except OSError:
    closed='unknown_transport_error'
conn=http.client.HTTPSConnection('clearing',int(port),context=ctx,timeout=8)
conn.connect()
peer=hashlib.sha256(conn.sock.getpeercert(True)).hexdigest()
protocol=conn.sock.version()
conn.request('GET','/release')
r=conn.getresponse();data=r.read()
Path(out).write_bytes(data)
print(json.dumps(dict(process=identity,status=r.status,bytes=len(data),body_sha=hashlib.sha256(data).hexdigest(),received_b64=base64.b64encode(data).decode('ascii'),control_port=8444,control_state=closed,
    server_cert_der_sha=peer,pid=os.getpid(),tls=protocol)))
conn.close()
