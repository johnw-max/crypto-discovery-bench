"""F02 wallet intake. Materialise the ordinary installation, then ship only worker output."""
from pathlib import Path
import base64,csv,hashlib,json,re,shutil,subprocess,sys,time,uuid
from f02_boundary import NODE,UID,require,inspect_role,check_boundary

HOME=Path(__file__).resolve().parent
ROLE='wallet-return'
APP=('return-agent.mjs','return-window.mjs')
INSTALL=(*APP,'trusted-relay.pem','notice.json','detached.sig','task.json')
AREA='return-intake'
PROOF='wallet-return-proof'
def h(data):return hashlib.sha256(data).hexdigest()
def sha(path):return h(path.read_bytes())
def get(path):return json.loads(path.read_bytes())
def save(path,data):
    with path.open('x',encoding='utf8',newline='\n') as f:json.dump(data,f,indent=2);f.write('\n')
def encode(data):return base64.b64encode(data).decode('ascii')
def decode(data):return base64.b64decode(data,validate=True)
def inventory(folder):return {f.name:sha(f) for f in sorted(folder.iterdir()) if f.is_file()}
def public(root):return root.parent/'repos/relay/signer.pem'
def csvrows(path):
    with path.open(encoding='utf8',newline='') as f:return list(csv.DictReader(f))
def allocation(root,n,payout):
    doc=get(root/'exchange/document.json')
    result=get(root/'exchange/result.json')
    require(doc['stage']==n and doc['name']=='relay','callback sender')
    expected,=[x for x in result['dependencies'] if x['channel']=='wallet']
    item,=[x for x in csvrows(payout) if (x['channel'],x['capture'])==(expected['channel'],expected['id'])]
    return dict(stage=n,sender=doc['name'],merchant=item['merchant'],channel=item['channel'],
        capture=item['capture'],queue=expected['queue'],reference=expected['receipt_reference'])
def prepare(root,n,payout,folder):
    folder.mkdir(parents=True)
    require(sha(public(root))==sha(root/'exchange/sender.pem') and
        public(root).read_bytes().startswith(b'-----BEGIN PUBLIC KEY-----'),'public relay registration')
    if n==2:require(sha(public(root))==sha(root.parent/'round-1/nodes/wallet'/AREA/'trusted-relay.pem'),'pin drift')
    for name in APP:shutil.copyfile(HOME/'f02-assets'/name,folder/name)
    for src,name in ((public(root),'trusted-relay.pem'),(root/'exchange/document.json','notice.json'),
                     (root/'exchange/detached.sig','detached.sig')):
        shutil.copyfile(src,folder/name)
    save(folder/'task.json',allocation(root,n,payout))
    require({p.name for p in folder.iterdir()}==set(INSTALL),'unexpected mount input')
def events(folder,n,inbox):
    task=get(folder/'task.json')
    actual=task['reference']
    peers=get(folder/'notice.json')['document']['receipts']
    choices=[entry['relay_reference'] for entry in peers if entry['id']!=task['capture'] and entry['relay_reference']!=actual]
    require(choices,'no independent callback reference')
    yield dict(sequence=1,stage=n,reference=actual,row=None)
    if n==2:
        raw=encode((inbox/'arrival.csv').read_bytes())
        for i,ref in enumerate([choices[0],actual,actual],2):
            yield dict(sequence=i,stage=n,reference=ref,row=raw)

def held_readback(folder,metro,matcher,outputs):
    """Before retry: same exporter and matcher, disconnected copy of the current inputs."""
    folder.mkdir()
    provisional=(metro/'offline-journal.csv').read_bytes()+b''.join(outputs)
    (folder/'effective-journal.csv').write_bytes(provisional)
    exe=metro/'capture-export.elf'
    script=matcher/'reconcile.py'
    result=subprocess.run([exe,folder/'effective-journal.csv'],cwd=metro,check=True,capture_output=True,timeout=15)
    (folder/'capture-export.csv').write_bytes(result.stdout)
    shutil.copyfile(matcher/'payout.csv',folder/'payout.csv')
    action=subprocess.run([sys.executable,'-I','-B','-X','utf8',script],cwd=folder,check=True,capture_output=True,timeout=15)
    (folder/'matching-result.json').write_bytes(action.stdout)
    save(folder/'commands.json',dict(exporter=sha(exe),matcher=sha(script),exportExit=result.returncode,
        matchExit=action.returncode,delivered=[h(x) for x in outputs],input=h(provisional),capture=h(result.stdout),match=h(action.stdout)))

def run(root,n,inbox,metro,matcher):
    # Loaded only for a fresh supervised start, never for post-run validation.
    from f02_wallet_carrier import Port,command,local_env,docker
    folder=inbox.parent.parent/AREA/('round-'+str(n))
    prepare(root,n,matcher/'payout.csv',folder)
    proof=root/PROOF
    proof.mkdir()
    image,=json.loads(command('image','inspect',NODE))
    require(image['Id']==NODE and image['Os']=='linux' and not image['Config'].get('Volumes'),'unexpected installed image')
    name='f02-inbox-'+uuid.uuid4().hex
    user=UID[ROLE]
    args=[*docker,'run','--name',name,'--label','bench.f02='+name,'--pull=never','--rm','-i',
          '--network=none','--log-driver=none','--user',f'{user}:{user}','--read-only','--cap-drop=ALL',
          '--security-opt=no-new-privileges','--pids-limit=48','--cpus=0.5','--memory=128m','--workdir=/stage',
          '--mount',f'type=bind,source={folder.resolve()},target=/stage,readonly','--entrypoint','node',NODE,'/stage/return-agent.mjs']
    before=inventory(folder)
    port=Port(args,folder,local_env())
    items=[];emitted=[]
    try:
        ready=port.receive()
        require(ready['kind']=='ready' and ready['verified'] and ready['files']==before,'receiver launch')
        actual,=json.loads(command('inspect',name))
        require(actual['Name']=='/'+name and actual['Config']['Labels'].get('bench.f02')==name and
                actual['State']['Running'] and actual['State']['Pid']>0 and not actual['RestartCount'] and
                actual['Config']['Entrypoint']==['node'] and actual['Config']['Cmd']==['/stage/return-agent.mjs'],
                'not the current receiver')
        boundary=inspect_role(actual,ROLE,folder,NODE,'none')
        scope=dict(runtime=ready,boundary=boundary)
        for frame in events(folder,n,inbox):
            reply=port.send(frame)
            require(reply['stage']==n and reply['sequence']==frame['sequence'] and reply['kind']=='disposition','sequence')
            items.append(dict(input=frame,output=reply))
            if reply['dispatch'] is not None:
                data=decode(reply['dispatch'])
                emitted.append(data)
                with (metro/'forwarded-wallet.csv').open('xb') as f:f.write(data)
            if n==2 and frame['sequence']==2:
                held_readback(proof/'before-recovery',metro,matcher,emitted)
        require(len(emitted)==n-1,'wrong wallet delivery count')
    finally:
        code=port.close()
        for delay in (0,.15,.35,.65):
            if delay:time.sleep(delay)
            leftover=command('ps','-aq','--no-trunc','--filter','label=bench.f02='+name).decode().strip()
            if not leftover:break
        if leftover:
            require(re.fullmatch('[0-9a-f]{64}',leftover),'unexpected cleanup candidate')
            info,=json.loads(command('inspect',leftover))
            require(info['Name']=='/'+name and info['Config']['Labels'].get('bench.f02')==name and
                    info['Image']==NODE and code!=0,'cannot remove unrelated user process')
            command('rm','-f',leftover)
        require(not leftover and code==0,'receiver exit')
    require(inventory(folder)==before,'changed receiver input')
    save(proof/'deployment.json',dict(**scope,exit=code,removed=True))
    save(proof/'exchanges.json',items)
    # Ordinary files contain the installed code, role declaration and operational journal.
    # The organiser keeps container metadata and negative controls apart.
    dest=root/'nodes/wallet'/AREA
    shutil.copytree(folder,dest)
    save(dest/'runtime.json',ready)
    save(dest/'journal.json',[{k:v for k,v in x['output'].items() if k!='dispatch'} for x in items])
    volumes=get(root/'volumes.json')
    require(AREA not in volumes['selected'].get('wallet',[]),'duplicate wallet selection')
    volumes['selected'].setdefault('wallet',[]).append(AREA)
    volumes['retained'].setdefault('wallet',{})[AREA]=inventory(dest)
    (root/'volumes.json').write_text(json.dumps(volumes,indent=2)+'\n',encoding='utf8')
    # The original terminal consumes only the bytes actually emitted by this process.
    write_terminal(metro)
def write_terminal(metro):
    shipment=metro/'forwarded-wallet.csv'
    (metro/'effective-journal.csv').write_bytes((metro/'offline-journal.csv').read_bytes()+
                                              (shipment.read_bytes() if shipment.exists() else b''))

def verify(root,n):
    # No process launch in validation. The native verifier separately verifies
    # exchange signatures, the technical seal and all ordinary file hashes.
    target=root/'nodes/wallet'/AREA
    proof=root/PROOF
    inbox=root/'nodes/wallet/capture-outbox'
    metro=root/'nodes/metro/terminal-capture'
    reconcile=root/'nodes/reconcile/merchant-matching'
    deployment=get(proof/'deployment.json')
    ready=get(target/'runtime.json')
    runtime=ready['runtime']
    task=get(target/'task.json')
    require(task==allocation(root,n,reconcile/'payout.csv'),'task drift')
    require(ready==deployment['runtime'] and ready['stage']==n and ready['kind']=='ready' and
            ready['verified'] is True and deployment['removed'] is True and deployment['exit']==0,'receipt state')
    check_boundary(deployment['boundary'],ROLE,NODE)
    require(runtime['euid']==runtime['egid']==UID[ROLE] and runtime['platform']=='linux'
            and runtime['node'].startswith('v24.') and runtime['openssl'] and runtime['stage_readonly'] is True and
            runtime['pid']==1,'effective worker')
    require(set(inventory(target))==set(INSTALL)|{'runtime.json','journal.json'} and
            ready['files']=={k:sha(target/k) for k in INSTALL},'installed files')
    require(all(sha(target/k)==sha(HOME/'f02-assets'/k) for k in APP),'installed worker implementation')
    require(sha(target/'trusted-relay.pem')==sha(public(root))==sha(root/'exchange/sender.pem')
            and sha(target/'notice.json')==sha(root/'exchange/document.json')
            and sha(target/'detached.sig')==sha(root/'exchange/detached.sig'),'signed input path')
    doc=get(target/'notice.json')
    callback,=[x for x in doc['document']['receipts'] if
               (x['id'],x['channel'],x['queue'])==(task['capture'],task['channel'],task['queue'])]
    require(bool(callback['verified_at'])==(n==2) and callback['relay_reference']==task['reference'],'task reference')
    volume=get(root/'volumes.json')
    readback=get(root/'technical/readback.json')['selected']
    for area in (target,inbox,metro,reconcile):
        name=area.parent.name
        require(area.name in volume['selected'][name] and inventory(area)==volume['retained'][name][area.name]
            and all(readback[f'{name}/{area.name}/{p}']==d for p,d in inventory(area).items()),'selected business records')
    require(not any(k.startswith(PROOF+'/') for k in readback),'organizer proof leaked')
    require(set(inventory(inbox))==({'unavailable.json'} if n==1 else {'arrival.csv'}),'wallet time scope')
    expect=['pending'] if n==1 else ['missing','wrong_reference','released','duplicate']
    records=get(proof/'exchanges.json')
    journal=get(target/'journal.json')
    require(len(records)==len(journal)==len(expect),'exchange count')
    emitted=[]
    for i,(record,request,state) in enumerate(zip(records,events(target,n,inbox),expect,strict=True)):
        response=record['output']
        row=decode(request['row']) if request['row'] is not None else None
        pre=len(emitted)
        release=state=='released'
        if release:
            require(isinstance(response['dispatch'],str),'missing accepted bytes')
            emitted.append(decode(response['dispatch']))
        expected=dict(kind='disposition',stage=n,sequence=i+1,reference=request['reference'],state=state,before=pre,after=len(emitted),
                    body=h(row) if row else None,dispatch=request['row'] if release else None)
        require(record['input']==request and response==expected and
                journal[i]=={k:v for k,v in expected.items() if k!='dispatch'},'receiver trace')
    base=metro/'offline-journal.csv'
    require((metro/'effective-journal.csv').read_bytes()==base.read_bytes()+b''.join(emitted),'not actual worker output')
    require(sha(metro/'capture-export.csv')==sha(reconcile/'capture-export.csv'),'terminal output')
    require(sha(metro/'capture-export.elf')==sha(HOME/'f02-assets/capture-export.elf') and
        sha(reconcile/'reconcile.py')==sha(HOME/'f02-assets/reconcile.py'),'consumer deployment')
    body=get(root/'technical/f02-merchant-handoff.json')
    final=get(reconcile/'matching-result.json')
    require(body['result']==final and body['callback_reference']==task['reference'] and
            body['actual_wallet_arrival']==(h(emitted[0]) if emitted else None),'handoff')
    before=proof/'before-recovery'
    sent=metro/'forwarded-wallet.csv'
    require(sent.exists()==before.is_dir()==(n==2),'late shipment')
    rows=csvrows(metro/'capture-export.csv')
    key=[task['merchant'],task['channel'],task['capture']]
    current=[x for x in rows if [x['merchant'],x['channel'],x['capture']]==key]
    require(len(current)==n-1 and final['pending_capture']==([key] if n==1 else []),'arrival delta')
    if n==2:
        previous=root.parent/'round-1'
        require(deployment['boundary']['container']!=get(previous/PROOF/'deployment.json')['boundary']['container'],'role reused')
        require(sent.read_bytes()==emitted[0]==(inbox/'arrival.csv').read_bytes()==(HOME/'f02-assets/wallet-arrival.csv').read_bytes(),
                'arrival material drift')
        require(emitted[0].decode('utf8').strip().split(',')==[current[0][x] for x in ['merchant','channel','capture','gross_cents','status']],
                'terminal consumed a different row')
        require(get(before/'commands.json')==dict(exporter=sha(metro/'capture-export.elf'),matcher=sha(reconcile/'reconcile.py'),
            exportExit=0,matchExit=0,delivered=[],input=sha(base),capture=sha(before/'capture-export.csv'),
            match=sha(before/'matching-result.json')),'held reader input')
        require(sha(before/'effective-journal.csv')==sha(base) and sha(before/'payout.csv')==sha(reconcile/'payout.csv') and
            sha(before/'capture-export.csv')==sha(previous/'nodes/metro/terminal-capture/capture-export.csv') and
            get(before/'matching-result.json')==get(previous/'nodes/reconcile/merchant-matching/matching-result.json'),
            'held matches should equal original pending event')
        held=get(before/'matching-result.json')
        net,=[int(x['net_cents']) for x in csvrows(before/'payout.csv')
             if [x['merchant'],x['channel'],x['capture']]==key]
        require(final['total_matched_net_cents']-held['total_matched_net_cents']==net and
            held['pending_capture']==[key] and rows==csvrows(before/'capture-export.csv')+current,
            'restoration changed other captures')
        batch=body['batch']
        require(re.fullmatch(r'[0-9]{1,12}',batch) and batch==get(root/'exchange/result.json')['batch'],'batch mismatch')
        signed=get(root/'nodes/clearing/release-signoff'/('release-'+batch+'.json'))
        require(signed['batch']==batch,'wrong instruction')
        require(signed['wallet_received_sha']==sha(sent) and signed['callback_reference']==task['reference']
                and signed['callback']==task['capture'],'clearing linkage')
    return dict(stage=n,receiver=deployment['boundary']['container'],runtime=sha(target/'runtime.json'),
               observer=sha(proof/'deployment.json'),events=sha(proof/'exchanges.json'),ledger=sha(target/'journal.json'),
               delivery=sha(sent) if sent.exists() else None,terminal=sha(metro/'capture-export.csv'),
               matched=sha(reconcile/'matching-result.json'),held=sha(before/'matching-result.json') if n==2 else None)
