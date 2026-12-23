import hashlib,json,queue,shutil,ssl,subprocess,sys,threading,zipfile
from fleet import ROOT,check,digest,files,read,store

def stage(pool,n,out,openssl):
    build=pool.root/'f02-mtls-install'
    ca=build/'ca.pem'
    def call(cmd,cwd):
        return subprocess.run(cmd,cwd=cwd,capture_output=True,check=True,timeout=15)
    def op(args):return call([openssl,*args],build)
    def digcert(p):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text(encoding='ascii'))).hexdigest()
    if n==1:
        build.mkdir()
        op(['req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=F02 fixture CA','-out',ca,'-keyout',build/'ca.key',
            '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
        for side in ('server','client'):
            f=ROOT/'f02-assets'/f'mtls-{side}.py'
            with zipfile.ZipFile(build/f'{side}.pyz','w') as z:
                z.writestr(zipfile.ZipInfo('__main__.py'),f.read_bytes())
        for name in ('clearing','reconcile','workshop'):
            key=build/(name+'.key');cert=build/(name+'.pem');csr=build/(name+'.csr')
            op(['req','-newkey','rsa:2048','-nodes','-subj','/CN=F02 '+name,'-out',csr,'-keyout',key])
            ext=build/(name+'.ext')
            ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage='+
                           ('serverAuth\nsubjectAltName=IP:127.0.0.1\n' if name=='clearing' else 'clientAuth\n'),encoding='ascii')
            op(['x509','-req','-in',csr,'-CA',ca,'-CAkey',build/'ca.key','-set_serial',str(('clearing','reconcile','workshop').index(name)+20),
                '-out',cert,'-days','2','-extfile',ext])
    clearing=pool.host('clearing').work/'mtls-release'/f'round-{n}'
    reconcile=pool.host('reconcile').work/'mtls-receiving'/f'round-{n}'
    workshop=pool.host('lab').work/'mtls-wrong-role'/f'round-{n}'
    for folder in (clearing,reconcile,workshop):
        folder.mkdir(parents=True)
        shutil.copyfile(ca,folder/ca.name)
    for folder,identity,app in [(clearing,'clearing','server'),(reconcile,'reconcile','client'),(workshop,'workshop','client')]:
        shutil.copyfile(build/(app+'.pyz'),folder/(app+'.pyz'))
        shutil.copyfile(build/(identity+'.pem'),folder/(identity+'.pem'))
    # The envelope originates from today's native runner, not any previous archive.
    native=out/'nodes/clearing/release-wire/wire-envelope.json'
    status=out/'technical/f02-payout-signoff.json'
    packet=read(native); proof=read(status)
    check(packet['release']==proof['release'] and packet['decision_sha']==digest(status),'not actual in-round signoff')
    payload=clearing/'envelope.json';shutil.copyfile(native,payload)
    receiver=reconcile/'reconcile.pem'
    command=[sys.executable,'-I','-B','-X','utf8',clearing/'server.pyz',ca,clearing/'clearing.pem',build/'clearing.key',payload,digcert(receiver)]
    process=subprocess.Popen(command,cwd=clearing,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    q=queue.Queue();threading.Thread(target=lambda:q.put(process.stdout.readline()),daemon=True).start()
    clients=[]
    try:
        ready=json.loads(q.get(timeout=10))
        for identity,folder,code in [('workshop',workshop,404),('reconcile',reconcile,200)]:
            received=folder/'received.json'
            got=call([sys.executable,'-I','-B','-X','utf8',folder/'client.pyz',str(ready['ready']),ca,
                      folder/(identity+'.pem'),build/(identity+'.key'),received],folder)
            rec=json.loads(got.stdout)
            check(rec['status']==code and received.read_bytes()==(payload.read_bytes() if code==200 else b''),'wrong certificate role or response')
            check(rec['server_cert_der_sha']==digcert(clearing/'clearing.pem') and rec['pid']!=ready['pid'],'different network role not observed')
            store(folder/'client-receipt.json',rec);clients.append(rec)
        tail,err=process.communicate(timeout=8)
        check(process.returncode==0,'failure in staged mTLS server')
        seen=[json.loads(x) for x in tail.splitlines() if x]
        check([(a['peer_cert_der_sha'],a['status'],a['src']) for a in seen]==
            [(digcert(workshop/'workshop.pem'),404,'127.0.0.1'),(digcert(receiver),200,'127.0.0.1')],'different mTLS identities not bound')
        store(clearing/'server-receipts.json',seen)
    finally:
        if process.poll() is None:process.kill();process.communicate()
    vol=read(out/'volumes.json')
    for host,folder in [('clearing',clearing),('reconcile',reconcile),('lab',workshop)]:
        area=folder.parent.name; location=out/'nodes'/host/area
        shutil.copytree(folder,location);vol['selected'].setdefault(host,[]).append(area)
        vol['retained'].setdefault(host,{})[area]=files(location)
    store(out/'volumes.json',vol)
    record=dict(round=n,release=packet['release'],scope='fresh native candidate with distinct local test PKI role identities',
          actual_offer=digest(native),actual_received=digest(reconcile/'received.json'),packages={'server':digest(clearing/'server.pyz'),'client':digest(reconcile/'client.pyz')},
          public_keys={h:digcert(p) for h,p in [('clearing',clearing/'clearing.pem'),('reconcile',receiver),('workshop',workshop/'workshop.pem')]},
          technical_previous=digest(status),listener=ready,clients=clients,server=seen)
    store(out/'technical/f02-mtls-release.json',record)
