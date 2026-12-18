from pathlib import Path
import time,hashlib,json,os,shutil,subprocess,sys,ssl,re
sys.path.insert(0,str(Path(__file__).resolve().parent))
from fleet import read,store,ROOT,digest,check,clean,sha
from routes import Channels,un,serialize
from binaries.kit import native_binary
from build_local import GO,ZIG
import csv
def prepare(cache,go,zig,openssl):
    cache=Path(cache).resolve()
    check(digest(go)==GO and digest(zig)==ZIG,'compiler hashes')
    tools={'go':str(go),'zig':str(zig),'openssl':str(openssl)}
    lib=native_binary.build(tools,cache/'support')
    program=cache/'readback.exe'
    env=clean(cache)
    env.update(GOCACHE=str(cache/'build'),GOPATH=str(cache/'gp'),GOWORK='off',GOENV='off',GOFLAGS='',GOTOOLCHAIN='local',GOPROXY='off',GOSUMDB='off',GOTELEMETRY='off',GOAMD64='v1',CGO_ENABLED='0',GOARCH='amd64',GOMAXPROCS='3',GOOS='windows')
    source=ROOT/'archive/archive.go'
    subprocess.run([go,'build','-trimpath','-buildvcs=false','-o',program,source],cwd=cache,env=env,stdin=subprocess.DEVNULL,check=True,timeout=230)
    bundle=dict(extensions=lib,program=dict(source=digest(source),sha256=digest(program),name=program.name,compiler=GO))
    small=cache/'readback-min.exe'
    subprocess.run([go,'build','-trimpath','-buildvcs=false','-ldflags=-s -w','-o',small,source],cwd=cache,env=env,stdin=subprocess.DEVNULL,check=True,timeout=230)
    bundle['program']['compact']=digest(small)
    if (ROOT/'trust/kit/native_trust.py').is_file():
        from trust.kit import native_trust
        bundle['trust']=native_trust.build(tools,cache/'authority')
    store(cache/'local.json',bundle)
    return digest(cache/'local.json')
def bind(root):
    bundle=read(root/'local.json')
    check((root/'support').resolve()==Path(bundle['extensions']['root']).resolve(),'support location')
    program=root/'readback.exe'
    check(not program.is_symlink() and digest(program)==bundle['program']['sha256'],'readback digest')
    return bundle
def attach(package):
    root=package.parents[1]
    bundle=bind(root)
    shutil.copyfile(root/'readback.exe',package/'readback.exe')
    shutil.copyfile(root/'readback-min.exe',package/'readback-min.exe')
    store(package/'readback.json',bundle['program'])
def begin(pool,tag,unit,root,package):
    pool.extras=bind(package.parents[1])
    pool.channels=Channels(pool,unit,root,package)
    pool.tag=tag
    if 'trust' in pool.extras:
        from trust.kit import native_trust
        roles={key:dict(host=host.name,role=role) for key,host,role in [('publisher',pool.sender,pool.flow['from']),('receiver',pool.receiver,pool.flow['to'])]}
        roles['observer']=dict(host=pool.channels.edge.name,role=pool.flow['to']+' / '+pool.channels.spec['domain'])
        pool.trust=native_trust.prepare(pool.extras['trust'],tag,roles,pool.root/'trust-material')
def extend(pool,n,out,bank):
    extra,receipt=pool.channels.supply(n,out)
    sw=out/'software';msg=(out/'exchange/document.json').read_bytes()
    timestamp=pool.flow['steps'][n-1].get('at')
    src=pool.sender.name
    role_work=pool.host(src).work
    application=pool.channels.spec['domain']+'-aggregate'
    check(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,54}',application),'aggregate application name')
    role_app=role_work/'apps'/application
    repo=out.parent/'repos'/src/'apps'/application
    if n==1:
        repo.mkdir(parents=True)
        role_app.mkdir(parents=True)
        for fn in ('client.go','engine.c'):
            for location in (repo,role_app):
                shutil.copyfile(ROOT/'binaries/kit'/fn,location/fn)
    for fn in ('client.go','engine.c'):
        check(digest(role_app/fn)==digest(repo/fn)==digest(ROOT/'binaries/kit'/fn),'role source drift')
    dist=sw/pool.channels.edge.name/'fallback'
    dist.mkdir(parents=True)
    slim=pool.channels.package/'readback-min.exe'
    check(digest(slim)==receipt['build']['compact'],'compact edition')
    shutil.copyfile(slim,dist/slim.name)
    receipt['module']=native_binary.run_round(pool.extras['extensions'],pool.tag,n,msg,sw,host=src,
                                              role_work=role_work,application=application,handoff_at=timestamp)
    if 'trust' in pool.extras:
        from trust.kit import native_trust
        receipt['trust']=native_trust.run_round(pool.trust,pool.tag,n,msg,out/'nodes',handoff_at=timestamp)
        with (bank/'hsm-keys.csv').open(encoding='utf-8-sig',newline='') as f:
            rows=list(csv.reader(f))
        if n==1:
            pool.initial=rows
        table=out/'hsm-keys.csv'
        with table.open('x',encoding='utf8',newline='') as f:
            writer=csv.writer(f,lineterminator='\n')
            writer.writerows(pool.initial)
            for row in receipt['trust']['hsm_rows']:
                writer.writerow([row[k] for k in pool.initial[0]] if isinstance(row,dict) else row)
        if n==1:shutil.copyfile(table,bank/'hsm-keys.csv')
    extra+=pool.chain.advance(n,out)
    vol=read(out/'volumes.json')
    for host in (out/'nodes').iterdir():
        for item in host.iterdir():
            if item.name not in ('archive','virtual','trust-evidence','unit'):continue
            name=host.name
            data={f.relative_to(item).as_posix():digest(f) for f in item.rglob('*') if f.is_file()}
            if item.name not in vol['selected'].setdefault(name,[]):vol['selected'][name].append(item.name)
            vol['retained'].setdefault(name,{})[item.name]=data
    store(out/'volumes.json',vol)
    receipt['samples']={f.relative_to(sw).as_posix():digest(f) for f in sw.rglob('*') if f.is_file()}
    receipt['selected']={f.relative_to(out/'nodes').as_posix():digest(f) for f in (out/'nodes').rglob('*') if f.is_file()}
    receipt['stage']=n
    store(out/'technical/readback.json',receipt)
    return extra
def verify_archive(root,unit):
    spec=read(unit/'channels.json')
    flow=read(unit/'flow.json')
    before=None
    for n in (1,2):
        r=root/f'round-{n}';s=read(r/'scope.json');t=read(r/'technical/readback.json')
        check(t['stage']==n,'archive stage')
        docs=[r/'exchange/document.json',r/'exchange/result.json']
        sw=r/'software'
        for key,folder in [('samples',sw),('selected',r/'nodes')]:
            check({p.relative_to(folder).as_posix():digest(p) for p in folder.rglob('*') if p.is_file()}==t[key],'changed '+key)
        native_binary.verify_round(unit.name,n,docs[0].read_bytes(),sw,flow['sender'],spec['domain']+'-aggregate',t['module'])
        if (ROOT/'trust/kit/native_trust.py').is_file():
            from trust.kit import native_trust
            native_trust.verify_round(unit.name,n,docs[0].read_bytes(),r/'nodes',t['trust'])
        pins=read(root/'authorities/pins.json')
        seen=t['readback']
        check(pins['issued_at']<t['issuance']['start']<=t['issuance']['end']<seen['received']<=seen['start']<=seen['end'],'wire timing')
        check(seen['registered']==digest(root/'authorities/pins.json'),'enrollment digest')
        routes=t['routes'];certs=[x['leaf'] for x in routes]
        check(len({(x['peer']['ip'],x['peer']['port']) for x in routes})==1 and len(set(x['peer']['dns'] for x in routes))==2,'not shared')
        shared=spec['change']=='share' or spec['change']=='divide' and n==1 or spec['change']=='merge' and n==2
        check((certs[0]['cert']==certs[1]['cert'])==shared,'leaf collision')
        check((certs[0]['spki']==certs[1]['spki'])==(shared or spec['change']=='reuse'),'key relation')
        if n==2:
            check(before[0]==routes[0]['peer']['port'],'port drift')
            if spec['change']=='roll':
                check(before[1][0]['spki']==certs[0]['spki'] and before[1][0]['anchor']!=certs[0]['anchor'],'renewal chain')
        before=(routes[0]['peer']['port'],certs)
        for i,m in enumerate(spec['channels']):
            o=t['items'][i];claim=o['content'];reply=o['outcome']
            src=read(docs[i]);src=src if i else src['document']
            target=routes[i];meta=target['peer'];origin=target['upstream']
            check(meta['dns']==m['name']+'.'+spec['domain']+'.test' and reply['service']==m['name'],'service drift')
            check(claim['value']==src[m['field']] and reply['scope']==m['field'] and reply['stage']==n and reply['document']==digest(docs[i]),'archive scope')
            check([x.get('error')for x in o['controls']]==['signature','seal','stage','audience','issuer'],'altered controls')
            check(sha(un(o['packet']['publicKey']))==reply['issuer']==pins['keys'][m['name']]==digest(root/'authorities'/(m['name']+'.der')),'registered archive signer')
            check(seen['from_wire'][i]==target['reply']['sha256'],'received input')
            check(target['reply']['sha256']==sha(serialize(o['packet'])) and target['reply']['der']==meta['der']==target['leaf']['cert'],'wrong body')
            observed=[x for x in t['requests'] if x['name']==meta['dns']]
            check([x['status'] for x in observed]==[200,421,404],'host isolation')
            calls=t['origins'][i]
            if target['policy']=='cached':
                check(not calls and observed[0]['origin'] is None,'unobserved upstream credited')
            else:
                check(len(calls)==1 and calls[0]['sha256']==observed[0]['sha256']==target['reply']['sha256'] and observed[0]['origin']['der']==origin['der'],'origin reply')
            check(any(all(p[k]==v for k,v in meta.items()) for p in s['targets'])==target['sampled'],'sampling mismatch')
            ctr=target['controls']
            check(ctr['crossed']==421 and ctr['other_round']==404 and all('UNRECOGNIZED_NAME' in ctr[key] for key in ('absent','unknown')),'negative')
            who=m['mirror']
            repo=root/'repos'/who/'apps'/m['name']
            source='archive.go' if i else 'issuer.mjs'
            check(digest(repo/source)==digest(ROOT/'archive'/source),'misplaced program')
            check(digest(sw/spec['edge']/'fallback/readback-min.exe')==t['build']['compact']!=t['build']['sha256'],'separate image')
            if i:check(digest(sw/who/'archive/readback.exe')==t['build']['sha256'] and t['build']['source']==digest(repo/source),'consumer image')
if __name__=='__main__':
    print(prepare(*(Path(x).resolve() for x in sys.argv[1:])))
