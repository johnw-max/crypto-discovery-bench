"""Prepare a released institution and open its product-neutral remote collection window.
Run from a trusted local host; only standard Docker Linux and Python are needed after
the benchmark's documented local images have been built. No product-specific adapter."""
from __future__ import annotations
import argparse,hashlib,ipaddress,json,os,pathlib,re,shutil,subprocess,sys,tarfile,uuid
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
REPO=HERE.parent
CASE=re.compile(r'[CFHLMPRT]0[1-4]')
SHA=re.compile(r'[0-9a-f]{64}')
LABEL='org.crypto-discovery-bench.remote-preparation'
ROLE=re.compile(r'(?:publisher|receiver|relay|edge|origin-[12]|node-[0-9]{2}|service-[0-9]{2})')
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(x):return hashlib.sha256(x).hexdigest()
def manifest(repo):
    raw=(repo/'manifest.json').read_bytes()
    files=json.loads(raw)['files']
    seen=set()
    for row in files:
        path=PurePosixPath(row['path']);p=(repo/path).resolve(strict=True)
        need(not path.is_absolute() and '..' not in path.parts and p.is_relative_to(repo.resolve()) and p.is_file() and not (repo/path).is_symlink() and row['path'] not in seen and SHA.fullmatch(row['sha256']),'invalid manifest path')
        need(sha(p.read_bytes())==row['sha256'],'release manifest mismatch: '+row['path']);seen.add(row['path'])
    return sha(raw)
def run_py(script,*a):
    # The portable entry self-locates its modules under -I; the container runner
    # imports sibling modules and needs its trusted script directory on sys.path.
    flags=['-I','-B'] if script.parent.name=='portable' else ['-E','-s','-B']
    return [sys.executable,*flags,str(script),*map(str,a)]
def execute(cmd,**kw):
    return subprocess.run(cmd,check=True,**kw)
def docker(a,*cmd):
    return ['docker','--context',a.context,*map(str,cmd)]
def inspect(a,kind,name):
    return json.loads(subprocess.check_output(docker(a,kind,'inspect',name)))[0]
def local_engine(a):
    need(not any(os.getenv(v) for v in ('DOCKER_HOST','DOCKER_CONTEXT','DOCKER_TLS_VERIFY','DOCKER_CERT_PATH')),'select a trusted local Docker context, not an inherited remote override')
    context=json.loads(subprocess.check_output(['docker','context','inspect',a.context]))[0]
    socket=context['Endpoints']['docker']['Host'];need(socket.startswith('unix://') or socket.startswith('npipe:////./pipe/docker'),'local Docker Linux context required')
    im=json.loads(subprocess.check_output(docker(a,'info','--format','{{json .OSType}}')));need(im=='linux','Docker must run Linux containers')
    arch=json.loads(subprocess.check_output(docker(a,'info','--format','{{json .Architecture}}')))
    arch={'x86_64':'amd64','amd64':'amd64','aarch64':'arm64','arm64':'arm64'}.get(arch)
    need(arch,'unsupported Docker engine architecture');return arch
def local_image(a,ref,arch=None,expected=None):
    image=inspect(a,'image',ref)
    need(re.fullmatch('sha256:[0-9a-f]{64}',image['Id']) and image['Os']=='linux' and (arch is None or image['Architecture']==arch) and (expected is None or image['Id']==expected),'trusted local Linux image identity or architecture differs: '+ref)
    need(not image['Config'].get('Volumes'),'unexpected declared image volumes')
    return image
def current_scope(a,path):
    raw=path.read_bytes();s=json.loads(raw)
    need(s['schema']==1 and s['status']=='ready-local-checkpoint' and s['stage'] in (1,2) and CASE.fullmatch(s['case']),'reference requires current ready institution round')
    stage=s["stage"]
    need(path.name==f"scope-round-{stage}.json", "reference requires canonical current scope, not a historical snapshot")
    receipt_path=path.parent/"receipt.json"
    target_path=path.parent/f"target-round-{stage}.json"
    need(receipt_path.is_file() and target_path.is_file(), "current checkpoint receipt or target unavailable")
    receipt=json.loads(receipt_path.read_bytes());target_raw=target_path.read_bytes();target=json.loads(target_raw)
    checkpoint=receipt.get("checkpoint",{});digest=sha(raw)
    need(receipt.get("status")=="running" and receipt.get("case")==s["case"] and
         checkpoint.get("stage")==stage and checkpoint.get("status")=="ready" and
         checkpoint.get("scopeManifest")==path.name and checkpoint.get("scopeManifestSHA256")==digest,
         "scope is not the owning runner's current ready checkpoint")
    records=[row for row in receipt.get("scopeManifests",[]) if row.get("stage")==stage]
    need(len(records)==1 and records[0].get("status")=="open" and
         records[0].get("targetManifest")==target_path.name and records[0].get("targetManifestSHA256")==sha(target_raw),
         "current target receipt does not match the open checkpoint")
    need(target.get("authorization",{}).get("active") is True and target.get("status")==s["status"] and
         target.get("stage")==stage and target.get("case")==s["case"] and target.get("networkName")==s["networkName"] and
         target.get("referenceScopeSHA256")==digest, "current target authorization does not match the scope")
    net=s['networkName'];need(re.fullmatch(r'fixture-[0-9a-f]{16}',net),'invalid dedicated bridge name')
    v=inspect(a,'network',net)
    need(v['Name']==net and v['Internal'] is True and v['Driver']=='bridge' and v.get('Labels',{}).get('org.fixture.linux-run')==net,'wrong dedicated fixture network')
    present={x['Name']:x['IPv4Address'].split('/')[0] for x in v.get('Containers',{}).values()}
    for t in [*s['nodes'],*s['network']]:
        role=t['role'];ip=ipaddress.ip_address(t['address'])
        need(ROLE.fullmatch(role) and ip.version==4 and ip.is_private and not ip.is_loopback and present.get(net+'-'+role)==str(ip),'live scope role/address differs from bridge')
    return s,sha(raw)
def secure_prepared_copy(stream,out):
    # Prepared bundle is a fixed flat collection of regular JSON/tar files. Do not
    # follow links or permit path traversal into the fresh host output directory.
    out.mkdir(exist_ok=False);names=set()
    with tarfile.open(fileobj=stream,mode='r|*') as archive:
        for row in archive:
            member=PurePosixPath(row.name)
            if str(member)=='.' and row.isdir():continue
            need(not member.is_absolute() and len(member.parts)==1 and re.fullmatch(r'[A-Za-z0-9_.-]+\.(?:json|tar)',member.name) and row.isfile() and member.name not in names,'unsafe/duplicate prepared archive member')
            names.add(member.name)
            with (out/member.name).open('xb') as f:shutil.copyfileobj(archive.extractfile(row),f)
    while stream.read(65536):pass
    need({'bindings.json','plan.json','estate.json','role.tar','receiver.tar','round-1.json','round-2.json'}<=names,'incomplete prepared archive')
    return sorted(names)
def prepare_inside(a):
    # Called only in the existing common Linux amd64 toolchain container.
    need(sys.platform=='linux' and CASE.fullmatch(a.case) and a.target_arch in ('amd64','arm64'),'unsupported preparation environment')
    need(manifest(REPO)==a.manifest_sha,'release differs inside preparation runtime')
    work=Path('/work/preparation');work.mkdir(exist_ok=False)
    observed=work/'observed';prepared=work/'prepared';cache=work/'cache';cache.mkdir()
    execute(run_py(REPO/'portable/launch.py','accept',a.case,'--repository',REPO,'--out',observed,'--workspace',cache))
    execute(run_py(REPO/'portable/launch.py','verify',a.case,'--repository',REPO,'--out',observed,'--workspace',cache))
    go=shutil.which('go');need(go,'common Linux toolchain has no Go')
    execute(run_py(HERE/'containers.py','prepare','--case',a.case,'--root',REPO,'--observed',observed,'--go',go,'--arch',a.target_arch,'--out',prepared))
    execute(run_py(HERE/'containers.py','verify','--case',a.case,'--prepared',prepared))
    return 0
def state_save(path,state):
    tmp=path.with_name('.'+path.name+'.'+uuid.uuid4().hex+'.tmp')
    with tmp.open('x',encoding='utf8') as f:json.dump(state,f,indent=2);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
def preparation_container_args(vol, image_id, case, arch, manifest_sha, memory_mib=None):
    need(re.fullmatch(r"fixture-preparation-[0-9a-f]{32}",vol),"invalid preparation session name")
    args=['run','--rm','--name',vol+'-prepare','--label',LABEL+'='+vol,'--network','none','--platform','linux/amd64','--pull=never','--user','65532:65532','--env','HOME=/work']
    if memory_mib is not None:
        need(isinstance(memory_mib,int) and memory_mib>0,"optional preparation memory must be positive MiB")
        args+=['--memory',str(memory_mib)+'m','--memory-swap',str(memory_mib)+'m']
    return args+['--mount','type=volume,source='+vol+',target=/work','--mount','type=bind,source='+str(REPO)+',target=/src,readonly','--entrypoint','python3',image_id,'-I','-B','/src/containers/remote_start.py','_prepare','--case',case,'--target-arch',arch,'--manifest-sha',manifest_sha]
def prepared_export_args(vol,image_id):
    need(re.fullmatch(r"fixture-preparation-[0-9a-f]{32}",vol),"invalid preparation session name")
    return ['run','--rm','--name',vol+'-export','--label',LABEL+'='+vol,'--network','none','--platform','linux/amd64','--pull=never','--user','65532:65532','--mount','type=volume,source='+vol+',target=/work,readonly','--entrypoint','tar',image_id,'-cf','-','-C','/work/preparation/prepared','.']
def start_plan(a):
    need(CASE.fullmatch(a.case),'choose one institution from the release')
    digest=manifest(REPO);arch=local_engine(a)
    memory_mib=getattr(a,"prep_memory_mib",None);need(memory_mib is None or (isinstance(memory_mib,int) and memory_mib>0),"optional preparation memory must be positive MiB")
    prep=local_image(a,a.prep_image,'amd64',a.prep_image_id)
    need(arch=='amd64' or a.allow_amd64_emulation,'common preparation runtime is amd64; native arm64/emulation validation is separate (explicit opt-in required)')
    access=None
    if a.profile=='ssh':
        need(a.public_key and a.public_key.is_file(),'SSH profile requires a scanner PUBLIC authorization key file')
        key=a.public_key.read_bytes()
        need(re.fullmatch(rb'(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\r?\n?',key),'one OpenSSH public key required; never supply the private key')
        access=local_image(a,a.access_base,arch,a.access_base_id)
    else:need(not a.public_key and not a.access_role,'network-only profile does not accept SSH keys or roles')
    need(all(ROLE.fullmatch(r) for r in a.access_role),'invalid authorized runtime role')
    if a.subnet:
        n=ipaddress.ip_network(a.subnet,strict=True);need(n.version==4 and n.is_private and 24<=n.prefixlen<=26,'optional subnet must be dedicated private /24-/26')
        # Reject existing engine routes; operator remains responsible for host/VM route collisions.
        for ident in subprocess.check_output(docker(a,'network','ls','-q'),text=True).splitlines():
            for z in inspect(a,'network',ident).get('IPAM',{}).get('Config') or []:
                if z.get('Subnet'):
                    m=ipaddress.ip_network(z['Subnet'],strict=False);need(m.version!=4 or not n.overlaps(m),'requested subnet overlaps another Docker network')
    return dict(status='PREFLIGHT_READY_NOT_EXECUTED',case=a.case,profile=a.profile,context=a.context,release_manifest_sha256=digest,preparation_image_id=prep['Id'],preparation_memory_mib=memory_mib,access_base_id=access['Id'] if access else None,engine_architecture=arch,preparation_profile='linux-amd64',compatibility='native amd64 engine' if arch=='amd64' else 'explicit amd64 preparation emulation; not independently validated',subnet=a.subnet or 'engine-assigned dedicated bridge',target_files=[str(a.out/'runtime'/f'target-round-{n}.json') for n in (1,2)],reference_scope_files=[str(a.out/'runtime'/f'scope-round-{n}.json') for n in (1,2)],limitations=['READY is fixture status, not an external scan result','use separate specialist/native profiles for platform-specific runtime controls'])
def start(a):
    out=a.out.resolve();need(not out.exists() and out.parent.is_dir() and not out.is_relative_to(REPO.resolve()),'use new output directory outside release checkout')
    state=start_plan(a);print(json.dumps(state,indent=2),flush=True)
    if not a.execute:return 0
    out.mkdir();status=out/'session.json';vol='fixture-preparation-'+uuid.uuid4().hex;state.update(status='PREPARING',preparation_volume=vol,preparation_container=vol+'-prepare',preparation_export_container=vol+'-export',preparation_ownership_label=LABEL+'='+vol);state_save(status,state)
    tag=state['preparation_image_id'];pre=state['release_manifest_sha256'];arch=state['engine_architecture']
    try:
        execute(docker(a,'volume','create','--label',LABEL+'='+vol,vol),stdout=subprocess.DEVNULL)
        need(inspect(a,'volume',vol).get('Labels',{}).get(LABEL)==vol,'preparation volume ownership differs')
        need(manifest(REPO)==pre,'source changed before preparation')
        # Source read-only and named volume retain real outputs without host UID/path coupling.
        args=preparation_container_args(vol,tag,a.case,arch,pre,state['preparation_memory_mib'])
        execute(docker(a,*args))
        # Export only regular prepared bundle files. Full observations stay in named volume.
        proc=subprocess.Popen(docker(a,*prepared_export_args(vol,tag)),stdout=subprocess.PIPE)
        try:state['prepared_files']=secure_prepared_copy(proc.stdout,out/'prepared')
        finally:proc.stdout.close();rc=proc.wait();need(rc==0,'prepared archive export failed')
        execute(run_py(HERE/'containers.py','verify','--case',a.case,'--prepared',out/'prepared'))
        need(manifest(REPO)==pre,'source changed before fixture run')
        cmd=run_py(HERE/'containers.py','run','--case',a.case,'--prepared',out/'prepared','--out',out/'runtime','--context',a.context,'--pause','--scope')
        if a.profile=='ssh':
            local_image(a,a.access_base,arch,state['access_base_id'])
            cmd+=['--access-base',a.access_base,'--access-base-id',state['access_base_id'],'--access-public-key',str(a.public_key.resolve())]
            for role in a.access_role:cmd+=['--access-role',role]
        if a.subnet:cmd+=['--access-subnet',a.subnet]
        state.update(status='FIXTURE_SESSION_STARTED',prepared_binding_sha256=sha((out/'prepared/bindings.json').read_bytes()));state_save(status,state)
        print('At ROUND READY, give the independent collector target-round-N.json. Keep scope-round-N.json for benchmark reference comparison in:',out/'runtime',flush=True)
        print('Run the authorized collector while paused; at first READY enter next, at second READY enter finish. This shell owns the fixture session.',flush=True)
        execute(cmd)
        state['status']='FIXTURE_SESSION_CLOSED';state['runtime_receipt_sha256']=sha((out/'runtime/receipt.json').read_bytes());state_save(status,state)
    except BaseException as e:
        state.update(status='INCOMPLETE_PRESERVED',error=type(e).__name__);state_save(status,state);raise
    print(json.dumps(state,indent=2));return 0
def reference(a):
    arch=local_engine(a);im=local_image(a,a.image,arch,a.image_id)
    scope,digest=current_scope(a,a.scope.resolve(strict=True))
    out=a.out.resolve();need(not out.exists() and out.parent.is_dir(),'fresh reference output required')
    client='fixture-reference-'+uuid.uuid4().hex[:16];label='org.crypto-discovery-bench.reference-client='+client
    sidecar=out.with_name(out.name+'.session.json');need(not sidecar.exists(),'fresh reference session evidence required')
    metadata=dict(status='STARTED',container=client,ownership_label=label,context=a.context,image_id=im['Id'],scope_sha256=digest,network=scope['networkName']);state_save(sidecar,metadata)
    args=['run','--rm','--name',client,'--label',label,'--pull=never','--network',scope['networkName'],'--user','65532:65532','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges=true','--memory','256m','--memory-swap','256m','--tmpfs','/tmp:rw,nosuid,nodev,mode=0700,uid=65532,gid=65532,size=32m','--mount','type=bind,source='+str(a.scope.resolve())+',target=/scope.json,readonly',im['Id'],'--scope','/scope.json','--scope-sha',digest,'--network-name',scope['networkName']]
    fd=None
    stderr=out.with_name(out.name+'.stderr')
    try:
        if a.ssh_key:
            fd=a.ssh_key.resolve(strict=True).open('rb');args[1:1]=['-i'];args+=['--ssh-key-stdin']
        need(not stderr.exists(),'fresh stderr evidence required')
        with out.open('xb') as f,stderr.open('xb') as err:r=subprocess.run(docker(a,*args),stdin=fd if fd else subprocess.DEVNULL,stdout=f,stderr=err)
        if r.returncode==0:
            _, ending_digest=current_scope(a,a.scope.resolve(strict=True))
            need(ending_digest==digest, "fixture checkpoint changed during independent reference collection")
        metadata.update(status='COMPLETE' if r.returncode==0 else 'INCOMPLETE',exit=r.returncode,receipt_sha256=sha(out.read_bytes()),stderr_sha256=sha(stderr.read_bytes()));state_save(sidecar,metadata)
    except BaseException as exc:
        metadata.update(status='INCOMPLETE',error=type(exc).__name__);state_save(sidecar,metadata);raise
    finally:
        if fd:fd.close()
    print('Independent reference receipt:',out,'exit',r.returncode);return r.returncode
def cleanup_preparation(a):
    local_engine(a);path=a.session.resolve(strict=True);state=json.loads(path.read_bytes())
    need(state.get("context")==a.context and state.get("status") in ("FIXTURE_SESSION_CLOSED","INCOMPLETE_PRESERVED"),"close the owning session before removing preparation evidence")
    vol=state.get("preparation_volume","")
    need(re.fullmatch(r"fixture-preparation-[0-9a-f]{32}",vol),"unknown preparation volume; no cleanup")
    v=inspect(a,"volume",vol)
    need(v.get("Name")==vol and v.get("Labels",{}).get(LABEL)==vol,"preparation volume ownership differs")
    need(not subprocess.check_output(docker(a,"ps","-a","-q","--filter","volume="+vol)).strip(),"volume still used; no cleanup")
    if not a.execute:
        print(json.dumps(dict(status="CLEANUP_PREFLIGHT_NOT_EXECUTED",volume=vol,warning="complete native preparation evidence will be removed")));return 0
    execute(docker(a,"volume","rm",vol));state["preparation_volume_removed"]=True;state_save(path,state);return 0
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='operation',required=True)
    run=sub.add_parser('start',help='prepare, start, and hold an institution at its two live checkpoints (preflight by default)')
    run.add_argument('--case',required=True);run.add_argument('--out',required=True,type=Path);run.add_argument('--context',default='default')
    run.add_argument('--profile',choices=('ssh','network'),default='ssh')
    run.add_argument('--prep-image',default='crypto-bench-linux:local');run.add_argument('--prep-image-id')
    run.add_argument('--access-base',default='fixture-access-base:local');run.add_argument('--access-base-id')
    run.add_argument('--public-key',type=Path);run.add_argument('--access-role',action='append',default=[]);run.add_argument('--subnet')
    run.add_argument('--allow-amd64-emulation',action='store_true');run.add_argument('--prep-memory-mib',type=int,help='optional explicit preparation container limit; no default added');run.add_argument('--execute',action='store_true')
    ref=sub.add_parser('reference',help='run the optional product-neutral independent reference client against the active scope')
    ref.add_argument('--scope',required=True,type=Path);ref.add_argument('--out',required=True,type=Path);ref.add_argument('--context',default='default')
    ref.add_argument('--image',default='fixture-reference-client:local');ref.add_argument('--image-id');ref.add_argument('--ssh-key',type=Path)
    clean=sub.add_parser('cleanup-preparation',help='explicitly remove unused retained preparation evidence after reviewing ownership (preflight by default)')
    clean.add_argument('--session',required=True,type=Path);clean.add_argument('--context',default='default');clean.add_argument('--execute',action='store_true')
    inner=sub.add_parser('_prepare',help=argparse.SUPPRESS)
    inner.add_argument('--case',required=True);inner.add_argument('--target-arch',required=True);inner.add_argument('--manifest-sha',required=True)
    a=p.parse_args()
    try:return {'start':start,'reference':reference,'cleanup-preparation':cleanup_preparation,'_prepare':prepare_inside}[a.operation](a)
    except (ValueError,OSError,subprocess.CalledProcessError,KeyError) as e:p.exit(1,'Benchmark remote session stopped: '+str(e)+'\n')
if __name__=='__main__':raise SystemExit(main())
