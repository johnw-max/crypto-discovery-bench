from f02_boundary import inspect_role,verify_clearing,PYTHON,ROLES,NODE
import f02_intake, f02_assignment as task
import base64, hashlib, re, ipaddress, secrets, json, shutil, ssl, subprocess, time, uuid
from pathlib import Path
docker=['{{DOCKER_CLI}}','--host','npipe:////./pipe/dockerDesktopLinuxEngine']
image=PYTHON
def call(args,timeout=15):
    r=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if r.returncode: raise RuntimeError('{}: {}'.format(' '.join(map(str,args[:5])),r.stderr.strip()))
    return r.stdout
def d(*args):return call([*docker,*args])
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def certificate_digest(p):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text(encoding="ascii"))).hexdigest()
def read(p):return json.loads(p.read_bytes())
def write(p,v):p.write_text(json.dumps(v,indent=2)+'\n',encoding='utf-8')
def check(v,m):
    if not v:raise RuntimeError(m)
def stage(pool,n,out,openssl):
    work=pool.root/'f02-native-container-keys'
    ca=work/'ca.pem'
    proof_dir=out/'deployment-proof'
    proof_dir.mkdir()
    stable=out/'nodes/clearing/mtls-release/envelope.json'
    source=stable.read_bytes()
    wire=read(out/'technical/f02-mtls-release.json')
    sign=out/'technical/f02-payout-signoff.json'
    check(wire['round']==n and wire['actual_offer']==wire['actual_received']==sha(stable)
          and read(stable)['decision_sha']==sha(sign),'not actual current round signoff')
    def op(args):return call([openssl,*args])
    if n==1:
        work.mkdir()
        op(['req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=F02 container test CA','-out',ca,'-keyout',work/'ca.key',
            '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
    # The second task gets a distinct transport leaf, not a new OS account.
    leaves=[('clearing',21001),('reconcile',21002),('workshop',21003)] if n==1 else [(task.STAGE,21005)]
    for role,serial in leaves:
        folder=work/role;folder.mkdir()
        key=folder/'test.key';cert=folder/'role.pem'; csr=work/(role+'.csr')
        op(['req','-newkey','rsa:2048','-nodes','-subj','/CN=F02 '+role,'-out',csr,'-keyout',key])
        conf=work/(role+'.ext')
        conf.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage='+
                        ('serverAuth\nsubjectAltName=DNS:clearing\n' if role=='clearing' else 'clientAuth\n'),encoding='ascii')
        op(['x509','-req','-in',csr,'-CA',ca,'-CAkey',work/'ca.key','-set_serial',str(serial),
            '-out',cert,'-days','2','-extfile',conf])
        shutil.copyfile(ca,folder/'ca.pem')
        if role in ('reconcile',task.STAGE):continue
        shutil.copyfile(Path(__file__).with_name('f02-isolation-server.py' if role=='clearing' else 'f02-isolation-client.py'),folder/'app.py')
        shutil.copyfile(Path(__file__).with_name('f02_boundary.py'),folder/'f02_boundary.py')
    receiver_key=f02_intake.stage_recipient(work/'reconcile',out,n)
    extra=[]
    if n==2:
        task.prepare(work/task.STAGE,work/'reconcile',out)
        extra.append(certificate_digest(work/task.STAGE/'role.pem'))
    feeds=f02_intake.stream(source,n)
    write(work/'clearing'/'feed.json',[f02_intake.encode(x) for x in feeds[:-1]])
    markers={}
    for role in ROLES:
        marker=work/role/('mark-'+role+'.json')
        write(marker,dict(role=role,stage=n,input=(receiver_key if role=='reconcile' else sha(stable)),nonce=uuid.uuid4().hex))
        shutil.copyfile(marker,proof_dir/marker.name)
        markers[role]=sha(marker)
    identities={r:certificate_digest(work/r/'role.pem') for r in ('clearing','reconcile','workshop')}
    for r in identities:
        shutil.copyfile(work/r/'role.pem',proof_dir/(r+'.pem'))
    shutil.copyfile(ca,proof_dir/'ca.pem')
    image_id=json.loads(d('image','inspect',image))[0]['Id']
    check(image_id==PYTHON,"clearing image drift")
    check(json.loads(d('image','inspect',NODE))[0]['Id']==NODE,"receiver image drift")
    tag='f02-live-'+uuid.uuid4().hex
    label='bench.clearing='+tag
    rounds=[]
    # One internal segment for the current window, with no host port bindings.
    pool=list(ipaddress.ip_network('10.254.242.0/24').subnets(new_prefix=28))
    secrets.SystemRandom().shuffle(pool)
    for subnet in pool:
        try:
            network_id=d('network','create','--internal','--subnet',str(subnet),'--label',label,tag).strip()
        except RuntimeError as exc:
            if 'pool overlaps' not in str(exc).lower():
                raise
            continue
        break
    else:
        raise RuntimeError('No available private subnet for this window.')
    check(re.fullmatch('[0-9a-f]{64}',network_id),'missing private network id')
    def owned_network():
        info,=json.loads(d('network','inspect',network_id))
        check(info['Id']==network_id and info['Internal'] is True and info['Name']==tag and
              info['Labels'].get('bench.clearing')==tag,'unexpected network identity')
        return info
    def owned_ids():
        found=d('ps','-aq','--no-trunc','--filter','label='+label).split()
        for identifier in found:
            check(re.fullmatch('[0-9a-f]{64}',identifier),'unexpected container id')
        return found
    def clear_roles(force):
        # All four possible jobs have a per-window owner, exact image and network.
        expected={'clearing':(PYTHON,21001),'workshop':(PYTHON,21003),
                  'reconcile':(NODE,21002),'task':(NODE,21002)}
        for cid in owned_ids():
            item,=json.loads(d('container','inspect',cid))
            key=item['Name'].removeprefix('/'+tag+'-')
            check(key in expected and item['Name']=='/'+tag+'-'+key and item['Id']==cid,
                  'unrecognized local job')
            image,uid=expected[key]
            cfg=item['Config']
            check(cfg['Labels'].get('bench.clearing')==tag and item['Image']==image and
                  cfg['User']==f'{uid}:{uid}' and item['HostConfig']['NetworkMode']==tag,
                  'refusing ambiguous cleanup')
            if force and item['State']['Running']:
                d('stop','--time','3',cid)
            d('rm',cid)
        check(not owned_ids(),'private jobs remain')
    try:
        network=owned_network()
        check(any(item.get('Subnet')==str(subnet) for item in network['IPAM']['Config']),
              'private network subnet mismatch')
        def roles(role,uid):
            return ['--label',label,'--network',tag,'--user',f'{uid}:{uid}','--read-only','--cap-drop','ALL',
              '--security-opt','no-new-privileges','--pids-limit','32','--memory','96m','--cpus','0.35',
              '--tmpfs','/tmp:size=8m,mode=1777','--mount',f'type=bind,source={work/role},target=/stage,readonly',
              '--pull','never']
        (work/'clearing'/'envelope.json').write_bytes(source)
        base=docker+['run','-d','--name',tag+'-clearing','--network-alias','clearing',*roles('clearing',21001),image_id,
                     'python','-I','-B','/stage/app.py','/stage/ca.pem','/stage/role.pem','/stage/test.key','/stage/envelope.json',
                     certificate_digest(work/'reconcile'/'role.pem'),*extra,'clearing']
        server=call(base).strip()
        check(server in owned_ids(),'unbound clearing server')
        inst=json.loads(d('inspect',server))[0]
        boundaries={'clearing':inspect_role(inst,'clearing',work/'clearing',image_id,tag)}
        check(inst['HostConfig']['ReadonlyRootfs'] and not inst['HostConfig']['PortBindings'] and len(inst['Mounts'])==1 and not inst['Mounts'][0]['RW'],'server boundary')
        for attempt in range(35):
            if 'ready' in d('logs',server):break
            time.sleep(.1)
        else:raise RuntimeError('test listener did not start')
        deliveries=[]
        for role,uid,want in [('workshop',21003,404),('reconcile',21002,200)]:
            ingress=role=='reconcile'
            cmd=['--entrypoint','node',NODE,'/stage/app.mjs'] if ingress else [
                 image_id,'python','-I','-B','/stage/app.py','8443','/stage/ca.pem','/stage/role.pem','/stage/test.key','/tmp/received.json',role]
            client=d('run','-d','--name',tag+'-'+role,*roles(role,uid),*cmd).strip()
            check(client in owned_ids(),'unbound receiver')
            state=json.loads(d('inspect',client))[0]
            boundaries[role]=inspect_role(state,role,work/role,NODE if ingress else image_id,tag)
            check(state['Config']['User']==f'{uid}:{uid}' and state['HostConfig']['ReadonlyRootfs'] and not state['Mounts'][0]['RW']
                  and not state['HostConfig']['PortBindings'],'receiver boundary')
            check(d('wait',client).strip()=='0','client failure')
            record=json.loads(d('logs',client))
            if ingress:
                check(state['Config'].get('Entrypoint')==['node'] and state['Config']['Cmd']==['/stage/app.mjs'],'wrong receiver command')
                f02_intake.retain(record,work/role,out)
            received=proof_dir/(role+'-received.json')
            received.write_bytes(base64.b64decode(record.pop('received_b64'),validate=True))
            check(received.read_bytes()==(source if want==200 else b''),'captured receipt differs')
            check(record['status']==want and record['body_sha']==(sha(stable) if want==200 else hashlib.sha256(b'').hexdigest()),'wrong recipient bytes')
            check(record['server_cert_der_sha']==certificate_digest(work/'clearing'/'role.pem'),'server TLS identity')
            check(record['control_state']=='observed_tcp_refused','selected alternate port not positively refused')
            deliveries.append(dict(role=role,container=client,uid=record['process']['euid'],readonly_root=boundaries[role]['readonly_root'],only_role_mount=boundaries[role]['role_mount_count']==1,observation=record))
        if n==2:
            client=d('run','-d','--name',tag+'-task',*roles(task.STAGE,21002),
                     '--entrypoint','node',NODE,'/stage/app.mjs').strip()
            check(client in owned_ids(),'unbound receiver')
            state=json.loads(d('inspect',client))[0]
            identity=inspect_role(state,'reconcile',work/task.STAGE,NODE,tag)
            check(identity['container']==client and state['Config'].get('Entrypoint')==['node']
                  and state['Config']['Cmd']==['/stage/app.mjs'],'wrong alternate receiver')
            check(d('wait',client).strip()=='0','alternate task failure')
            control=task.retain(work/task.STAGE,out,json.loads(d('logs',client)),identity)
        check(d('wait',server).strip()=='0','server failure')
        obs=[json.loads(l) for l in d('logs',server).splitlines()]
        if n==2:
            control['sent']=obs.pop()
            check(control['sent']['peer_cert_der_sha']==extra[0],'alternate task order')
        authorized=obs[2:]
        check(len(authorized)==(1 if n==1 else 4),'authorized transport count')
        obs=[*obs[:2],authorized[-1]]
        check([o['status'] for o in obs[1:]]==[404,200] and [o['peer_cert_der_sha'] for o in obs[1:]]==[certificate_digest(work/(r+'/role.pem')) for r in ('workshop','reconcile')],'server mutually authenticated identities')
        base_scope=read(out/'scope.json')
        coast=any(i.get('node')=='coast' for i in base_scope['targets'])
        check(coast==(n==1),'source coastal exclusion changed')
        rounds.append(dict(stage=n,source=sha(stable),expected_release=read(stable)['release'],coast_from_native_scope='in original R1 sample' if coast else 'R2 not selected; not probed here',
                           clearing_uid=obs[0]["process"]["euid"],clearing_container=server,boundary=boundaries,markers=markers,clients=deliveries,server_status=obs,receiver_key=receiver_key,deliveries=authorized,source_mode='fresh native round'))
        if n==2:rounds[0]['assignment_check']=control
        clear_roles(False)
        write(proof_dir/'proof.json',dict(mode='fresh native round under distinct local containers',image_id=image_id,identity_digests=identities,network=dict(private=True,no_host_ports=True),rounds=rounds))
        verify_clearing(read(proof_dir/'proof.json'),n,sha(stable),proof_dir)
        evidence=f02_intake.verify(out,n,rounds[0])
        extra_receipt=task.verify(out,n,rounds[0])
        write(out/'technical/f02-container-boundary.json',dict(intake=evidence,assignment_check=extra_receipt,mode='same native round, private container boundary',source_path=stable.relative_to(out).as_posix(),recipient_path='deployment-proof/reconcile-received.json',rejected_path='deployment-proof/workshop-received.json',original_sha=sha(stable),observed_sha=sha(proof_dir/'reconcile-received.json')))
    finally:
        owned_network()
        clear_roles(True)
        check(not owned_network().get('Containers'),'unexpected attachment on private network')
        d('network','rm',network_id)
        check(not d('network','ls','-q','--filter','label='+label).strip(),'network not released')
