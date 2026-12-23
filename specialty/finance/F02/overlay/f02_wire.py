import base64,os,queue,secrets,shutil,subprocess,sys,threading
from fleet import ROOT,check,digest,files,read,store

def stage(pool,n,out,tool):
    assets=ROOT/'f02-assets'
    temp=pool.root/'f02-release-wire-test-only'
    key=temp/'wire.key'; cert=temp/'pinned.pem'
    if n==1:
        temp.mkdir()
        cmd=[tool,'req','-new','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=F02 isolated local clearance',
             '-addext','subjectAltName=IP:127.0.0.1','-days','2','-out',cert,'-keyout',key]
        subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=20)
    src=pool.host('clearing').work/'release-wire'/f'round-{n}'
    dst=pool.host('reconcile').work/'release-wire-client'/f'round-{n}'
    src.mkdir(parents=True); dst.mkdir(parents=True)
    shutil.copyfile(cert,src/'server-cert.pem')
    shutil.copyfile(cert,dst/'pinned-cert.pem')
    serve=src/'payout-wire-server.py'; recv=dst/'payout-wire-client.py'
    shutil.copyfile(assets/serve.name,serve);shutil.copyfile(assets/recv.name,recv)
    decision=out/'technical/f02-payout-signoff.json'
    state=read(decision)
    packet=dict(stage=n,release=state['release'],decision_sha=digest(decision))
    if state['release']=='verified':
        r=out/'nodes/clearing/release-signoff'
        packet['payload']=base64.b64encode((r/'release-1206.json').read_bytes()).decode('ascii')
        packet['signature']=base64.b64encode((r/'release-1206.sig').read_bytes()).decode('ascii')
    body=src/'wire-envelope.json'
    store(body,packet)
    landed=dst/'wire-envelope.json'
    env=os.environ.copy();env['F02_RELEASE_WIRE_TOKEN']=secrets.token_hex(32)
    server=subprocess.Popen([sys.executable,'-I','-B','-X','utf8',serve,body,cert,key],cwd=src,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    queue1=queue.Queue()
    def head():
        queue1.put(server.stdout.readline())
    reader=threading.Thread(target=head,daemon=True);reader.start()
    try:
        line=queue1.get(timeout=12);check(bool(line),'release wire did not listen')
        import json
        ready=json.loads(line)
        check(ready['address']=='127.0.0.1' and ready['pid']==server.pid,'not independent loopback process')
        client=subprocess.run([sys.executable,'-I','-B','-X','utf8',recv,str(ready['port']),dst/'pinned-cert.pem',landed],
            cwd=dst,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=12)
        tail,errors=server.communicate(timeout=10)
        check(server.returncode==0,'release wire failed')
        client_obs=json.loads(client.stdout)
        server_obs=[json.loads(s) for s in tail.splitlines() if s]
        check(len(client_obs)==len(server_obs)==2,'wire evidence count')
        check([v['status'] for v in client_obs]==[404,200] and [v['status'] for v in server_obs]==[404,200],'unexpected wire decisions')
        check(client_obs[0]['bytes']==server_obs[0]['bytes']==0,'credential control leaked data')
        check(client_obs[1]['pid']!=server.pid and server_obs[1]['peer']=='127.0.0.1','roles not independently executed')
        check(digest(body)==digest(landed)==client_obs[1]['body_sha']==server_obs[1]['body_sha'],'on-wire bytes differ')
        if n==1: check('signature' not in read(landed),'unsigned first round release misrepresented')
        else:
            d=read(landed); role=out/'nodes/reconcile/release-verifier'
            check(base64.b64decode(d['payload'])==(role/'release-1206.json').read_bytes() and base64.b64decode(d['signature'])==(role/'release-1206.sig').read_bytes(),'TLS handoff not independently verified release')
        store(src/'server-observation.json',server_obs)
        store(dst/'client-observation.json',client_obs)
    finally:
        if server.poll() is None: server.kill(); server.communicate()
    vol=read(out/'volumes.json')
    for h,p in [('clearing',src),('reconcile',dst)]:
        name=p.parent.name; archive=out/'nodes'/h/name
        shutil.copytree(p,archive);vol['selected'].setdefault(h,[]).append(name)
        vol['retained'].setdefault(h,{})[name]=files(archive)
    store(out/'volumes.json',vol)
    store(out/'technical/f02-release-wire.json',dict(stage=n,mode='authenticated loopback TLS, different OS processes on same host',release=state['release'],inherited_signoff_sha=digest(decision),
          envelope_sha=digest(landed),listener=ready,client=client_obs,server=server_obs,public_cert_sha=digest(cert)))
