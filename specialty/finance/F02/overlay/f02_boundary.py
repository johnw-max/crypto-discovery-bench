"""Small synthetic role boundary. The Linux side reads only its own marker and application."""
import hashlib,json,os,re,stat,sys
from pathlib import Path
UID={'clearing':21001,'reconcile':21002,'workshop':21003,'custody':21004,'wallet-return':21006}
OFFLINE={'custody','wallet-return'}
PYTHON=os.environ.get("BENCH_PYTHON_IMAGE")
NODE=os.environ.get("BENCH_NODE_IMAGE")
ROLES=('clearing','workshop','reconcile')
def require(ok,msg):
    if not ok:raise ValueError(msg)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def process_identity(role):
    require(role in ROLES,'unknown role')
    path=Path('/stage')
    names={}
    for key in ROLES:
        p=path/('mark-'+key+'.json')
        try:
            meta=p.lstat()
        except FileNotFoundError:names[key]='not_mounted'
        else:
            require(key==role and stat.S_ISREG(meta.st_mode) and meta.st_size<1024,'unexpected marker')
            names[key]=digest(p)
    require(names[role]!='not_mounted','missing role marker')
    return dict(role=role,pid=os.getpid(),euid=os.geteuid(),egid=os.getegid(),markers=names,
            application=digest(path/'app.py'),boundary=digest(path/'f02_boundary.py'),
            stage_readonly=bool(os.statvfs(path).f_flag & os.ST_RDONLY))
def host_mount_is(expected,observed,name):
    if sys.platform=='linux':
        require(re.fullmatch(r'f02-(?:live-[a-f0-9]{32}-(?:clearing|workshop|reconcile|task)|(?:custody|inbox)-[a-f0-9]{32})',name),'role name')
        sealed=Path('/bridge/sealed')/name
        require(sealed.resolve()==sealed and sealed.is_dir(),'missing sealed role copy')
        def exact(folder):
            return {p.name:digest(p) for p in Path(folder).iterdir() if p.is_file() and not p.is_symlink()}
        require(exact(expected)==exact(sealed) and len(exact(sealed))==len(list(sealed.iterdir())),'sealed role input mismatch')
        host=os.environ['BENCH_HOST_ROOT'];platform=os.environ['BENCH_HOST_PLATFORM']
        if platform in ('Linux','Darwin'):
            expected=host.rstrip('/')+'/private-sealed/'+name
            return expected.startswith('/') and '..' not in expected.split('/') and observed.rstrip('/')==expected
        require(platform=='Windows','unsupported host path')
        host=host.replace(chr(92),'/').casefold().rstrip('/')+'/private-sealed/'+name
        actual=observed.replace(chr(92),'/').casefold().rstrip('/')
        require(re.fullmatch(r'[a-z]:/.+',host),'invalid Windows carrier path')
        variant=host[0]+host[2:]
        return actual==host or any(actual==prefix+variant for prefix in ('/run/desktop/mnt/host/','/host_mnt/','/mnt/host/','/mnt/'))
    # Docker Desktop can report the Windows path or the engine's translated mount.
    path=Path(expected).resolve(strict=True).as_posix().casefold().rstrip('/')
    actual=observed.replace(chr(92),'/').casefold().rstrip('/')
    if path==actual:return True
    if not re.match(r'^[a-z]:/',path):return False
    variant=path[0]+path[2:]
    return any(actual==prefix+variant for prefix in ('/run/desktop/mnt/host/','/host_mnt/','/mnt/host/','/mnt/'))
def inspect_role(info,role,directory,image,network):
    mounts=info['Mounts'];config=info['Config'];host=info['HostConfig'];uid=UID[role]
    require(len(mounts)==1,'one isolated role bind only')
    mount=mounts[0]
    require(mount['Type']=='bind' and mount['Destination']=='/stage' and mount['RW'] is False and
            host_mount_is(directory,mount['Source'],info['Name'].lstrip('/')),'unexpected bind source or destination')
    require(info['Image']==image and config['User']==f'{uid}:{uid}' and host['ReadonlyRootfs'] and
            host['NetworkMode']==network and not host.get('PortBindings') and not host.get('Privileged') and
            not host.get('PublishAllPorts') and not host.get('CapAdd') and
            'ALL' in [x.upper() for x in host['CapDrop']],'role limits')
    require(not any(x for x in (info.get('NetworkSettings',{}).get('Ports') or {}).values()),'published ports')
    if role in OFFLINE:require(host['LogConfig']['Type']=='none','wallet log output')
    return dict(role=role,container=info['Id'],image=info['Image'],user=config['User'],
        role_mount_count=len(mounts),mount_type=mount['Type'],source_match=True,destination=mount['Destination'],
        writable=mount['RW'],readonly_root=host['ReadonlyRootfs'],no_ports=True,privileged=False,drop_all=True,
        network='none' if role in OFFLINE else 'internal',logging='none' if role in OFFLINE else 'synthetic service')
def check_boundary(rec,role,image):
    uid=UID[role]
    require(re.fullmatch('[a-f0-9]{64}',rec['container']) and rec==dict(role=role,container=rec['container'],
        image=image,user=f'{uid}:{uid}',role_mount_count=1,mount_type='bind',source_match=True,
        destination='/stage',writable=False,readonly_root=True,no_ports=True,privileged=False,drop_all=True,
        network='none' if role in OFFLINE else 'internal',logging='none' if role in OFFLINE else 'synthetic service'),'container binding')
def verify_clearing(proof,n,source,folder):
    require(proof['image_id']==PYTHON and proof['network']==dict(private=True,no_host_ports=True),'wrong delivery setting')
    rr,=proof['rounds']
    require(rr['stage']==n and rr['source']==source and set(rr['boundary'])==set(ROLES),'stale stage')
    server,wrong,correct=rr['server_status']
    require(server['ready']==8443 and server['pid']==wrong['pid']==correct['pid']==1,'wrong service')
    require([r['role'] for r in rr['clients']]==list(ROLES[1:]),'wrong client')
    require([r['observation']['status'] for r in rr['clients']]==[404,200],'unexpected delivery')
    require(len({x['container'] for x in rr['boundary'].values()})==3,'role reuse')
    require(set(rr['markers'])==set(ROLES) and len(set(rr['markers'].values()))==3,'duplicated marker')
    for role in ROLES:
        marker=folder/f'mark-{role}.json'
        label=json.loads(marker.read_bytes())
        require(set(label)=={'role','stage','input','nonce'} and label['stage']==n and label['role']==role and
            label['input']==(rr['receiver_key'] if role=='reconcile' else source) and re.fullmatch('[0-9a-f]{32}',label['nonce']) and
            digest(marker)==rr['markers'][role],'marker mismatch')
        runtime=rr['boundary'][role]
        check_boundary(runtime,role,NODE if role=='reconcile' else PYTHON)
        if role=='clearing':
            event=server
            require(runtime['container']==rr['clearing_container'] and rr['clearing_uid']==UID[role],'server binding')
        else:
            client,=[x for x in rr['clients'] if x['role']==role]
            event=client['observation']
            require(client['container']==runtime['container'] and client['uid']==UID[role] and client['readonly_root'] and
                    client['only_role_mount'],'client binding')
            require(event['control_port']==8444 and event['control_state']=='observed_tcp_refused','port control')
        identity=event['process']
        app='f02-isolation-server.py' if role=='clearing' else 'f02-isolation-client.py'
        module='f02_boundary.py'
        if role=='reconcile':
            app='f02-assets/reconcile-receiver.mjs'
            module='f02-assets/reconcile-intake.mjs'
        require(identity['role']==role and identity['pid']==event['pid']==1 and
                identity['euid']==identity['egid']==UID[role] and identity['stage_readonly'] is True and
                identity['application']==digest(Path(__file__).parent/app) and
                identity['boundary']==digest(Path(__file__).parent/module),'effective role identity')
        require(identity['markers']=={k:rr['markers'][k] if k==role else 'not_mounted' for k in ROLES},'marker visibility')
