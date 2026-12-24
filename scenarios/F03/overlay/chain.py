"""Run each processing step in a distinct local service or file station."""
import base64,csv,hashlib,json,os,shutil,ssl,subprocess as sp,tempfile,threading,queue,time,re
from pathlib import Path
from fleet import read,store,check,sha,digest,ROOT,clean
from host import request


def graph(unit):
    seen=set()
    nodes=read(unit/'services/graph.json')['nodes']
    for record in nodes:
        name=record['id']
        check(re.fullmatch('[a-z][a-z0-9-]{0,17}',name) and name not in seen,'role name')
        check(len(set(record['parents']))==len(record['parents']) and set(record['parents'])<=seen,'sources')
        check(record['mode'] in ('file','tls') and len(record.get('data',[None,None]))==2,'role settings')
        seen.add(name)
    closure={nodes[-1]['id']}
    for record in reversed(nodes):
        if record['id'] in closure:closure.update(record['parents'])
    check(closure==seen and len(seen)==8 and sum(z['mode']=='tls' for z in nodes)>=3,'disconnected roles')
    return nodes


def authority(pool,p,label):
    key=p/(label+'.key')
    out=p/(label+'.crt')
    pool.plant.cmd('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                   '-nodes','-sha256','-days','7','-subj','/CN='+label,
                   '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign',
                   '-keyout',key,'-out',out)
    return out,key


def issue(pool,folder,anchor,names,previous=None):
    crt,key=anchor
    target=folder/(names[0]+'.crt')
    csr=folder/(names[0]+'.csr')
    output=folder/(names[0]+'.key')
    args=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',output]
    if previous:
        output=previous['file']
        args=['-key',output]
    pool.plant.cmd('req','-new',*args,'-subj','/CN='+names[0],'-out',csr)
    ext=folder/(names[0]+'.ext')
    ext.write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName='+','.join('DNS:'+name for name in names)+'\n','ascii')
    pool.plant.cmd('x509','-req','-days','3','-sha256','-in',csr,'-CA',crt,'-CAkey',key,
                   '-set_serial',str(int.from_bytes(os.urandom(16),'big')+1),'-extfile',ext,'-out',target)
    text=target.read_text('ascii')
    return dict(cert=text,key=output.read_text('ascii'),ca=crt.read_text('ascii'),anchor=crt,
                file=output,der=sha(ssl.PEM_cert_to_DER_cert(text)))


class Station:
    def __init__(self,pool,record,unit,root):
        self.meta=record
        self.role=role=record['id']
        self.name='svc-'+role
        self.ip='127.0.'+str(pool.index)+'.'+str(2+len(pool.hosts))
        self.dns=role+'.'+unit.name.lower()+'.test'
        self.port=None
        self.cert=None
        self.old=None
        self.work=pool.root/self.name
        self.work.mkdir()
        app=root/'repos'/self.name/'apps'/role
        app.mkdir(parents=True)
        for f in [ROOT/'worker.mjs',unit/'services'/(role+'.mjs')]:
            shutil.copyfile(f,app/f.name)
            shutil.copyfile(app/f.name,self.work/f.name)
        self.proc=sp.Popen([pool.node,'worker.mjs',role,self.ip],cwd=self.work,env=clean(self.work),
                           stdin=sp.PIPE,stdout=sp.PIPE)
        self.p=self.proc
        self.lines=queue.Queue()
        def listen():
            try:
                for line in self.p.stdout:self.lines.put(line)
            finally:self.lines.put(None)
        self.read_thread=threading.Thread(target=listen,daemon=True)
        self.read_thread.start()
        check(self.name not in pool.hosts,'duplicate host')
        self.issuer=None
        pool.hosts[self.name]=self
        config=unit/'services/attested-source.json'
        if config.is_file() and self.role==read(config)['role']:
            from f03_roles.attested_source import Issuer
            self.issuer=Issuer(root,unit,self)
        decisions=unit/'services/attested-decisions.json'
        if decisions.is_file() and self.role in read(decisions):
            from f03_roles.decision import Decision
            check(self.issuer is None and self.meta['parents'],'decision cannot be a source')
            self.issuer=Decision(root,unit,self,read(decisions)[self.role])

    def send(self,op,**data):
        record=None
        if self.issuer and op=='start':
            data['signingPublic']=self.issuer.pub
            if self.meta['parents']:data['decisionFor']=self.role
        if self.issuer and op=='process':
            data['issued'],record=self.issuer.record(data['stage'],data['delivery'])
        self.p.stdin.write(json.dumps(dict(op=op,**data),ensure_ascii=False).encode()+b'\n')
        self.p.stdin.flush()
        line=self.lines.get(timeout=30)
        check(line,'station stopped '+self.name)
        q=json.loads(line)
        check('error' not in q,(self.name,q.get('error')))
        if record:
            check(record['envelope']==q['transfer'] and record['source']==q['input'],'wrong signer or unbound statement')
            q['sourceAuthority']=record
        if op=='stats':
            return {'workload':dict(port=self.port,active=True,served=q['visits'])} if self.port else {}
        return q

    def stop(self):
        self.p.stdin.close()
        try:self.p.wait(10)
        except sp.TimeoutExpired:self.p.kill();self.p.wait(5)
        self.read_thread.join(2)
        self.p.stdout.close()
        if self.issuer:self.issuer.close()
        return self.p.returncode

    def listen(self):
        if self.cert:return dict(dns=self.dns,key=self.cert['key'],cert=self.cert['cert'])

    def target(self):
        return dict(ip=self.ip,port=self.port,dns=self.dns,der=self.cert['der'],node=self.name,alias='workload')

    def entry(self):
        if self.port:
            return dict(id=self.role,mode='tls',ip=self.ip,port=self.port,dns=self.dns,
                        der=self.cert['der'],ca=self.cert['ca'],previousCA=self.old['ca'] if self.old else None)
        return dict(id=self.role,mode='file')


def append_table(p,rows):
    with p.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f);fields=reader.fieldnames;prior=list(reader)
    with p.open('w',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore',lineterminator='\n')
        w.writeheader();w.writerows(prior+rows)


class Chain:
    def __init__(self,pool,unit,root,bank):
        self.pool=pool
        self.root=root
        self.unit=unit
        self.nodes={r['id']:Station(pool,r,unit,root) for r in graph(unit)}
        self.live=[s for s in self.nodes.values() if s.meta['mode']=='tls']
        self.issuers=pool.root/'ca'
        self.issuers.mkdir()
        self.local=authority(pool,self.issuers,'Operations-'+unit.name)
        self.partner=authority(pool,self.issuers,'Counterparty-'+unit.name)
        first,second,*others=self.live
        pair=issue(pool,self.issuers,self.local,[first.dns,second.dns])
        first.cert=second.cert=pair
        for pos,x in enumerate(others):
            x.cert=issue(pool,self.issuers,self.partner if pos%2==0 else self.local,[x.dns])
        self.cutover=next(x for x in self.live if any(x.role in s.meta['parents'] for s in self.nodes.values()))
        # Source credentials are generated in the worker and never leave it.
        reg=[];names=[];identity={}
        for x in self.nodes.values():
            info=x.send('start',parents=x.meta['parents'],listener=x.listen())
            check(info['pid']==x.p.pid and info['ip']==x.ip and info['id']==x.role,'station bind')
            x.port=info['port']
            x.public=info['publicKey']
            identity[x.role]=sha(x.public.encode())
            title=x.meta['title']
            unlisted=x is next(v for v in self.nodes.values() if not v.port)
            reg.append({'Name':title,'Business functions':title,'Hosts':'' if unlisted else x.name,
                        'Repositories':'' if unlisted else x.name+':/apps/'+x.role,'Owner':'' if unlisted else title+' Duty Team',
                        'Endpoints':x.dns+':'+str(x.port) if x.port else ''})
            if x.port:names.append({'name':x.dns,'address':x.ip})
        for x in self.nodes.values():
            for parent in x.meta['parents']:
                (x.work/(parent+'.pem')).write_text(self.nodes[parent].public,'ascii',newline='\n')
            if x.issuer and x.meta['parents']:x.issuer.pin()
        append_table(bank/'cmdb-export.csv',reg)
        append_table(bank/'names.csv',names)
        store(root/'role-identities.json',dict(registered=time.time_ns(),signers=identity))

    def advance(self,n,out):
        if n==2:
            folder=self.issuers/'rotation'
            folder.mkdir()
            x=self.cutover
            x.old=x.cert
            x.cert=issue(self.pool,folder,self.partner,[x.dns],previous=x.old)
            for host in self.nodes.values():
                host.send('next',listener=host.listen() if host==x else None)
        step=self.pool.flow['steps'][n-1]
        context=dict(stage=n,source=step['input'],context=step.get('context',{}),
                     document=read(out/'exchange/document.json')['document'],
                     receipt=read(out/'exchange/result.json'),index=read(out/'technical/index.json'))
        transactions=out/'transactions'
        transactions.mkdir()
        record=[]
        for role,x in self.nodes.items():
            p=out/'nodes'/x.name/'unit'
            p.mkdir(parents=True)
            (p/'signer.pem').write_text(x.public,'ascii',newline='\n')
            config=['[exchange]',f'name={role}',f"mode={x.meta['mode']}"]
            if x.port:
                (p/'issuer.pem').write_text(x.cert['ca'],'ascii')
                # The second listener stays up after its public certificate file leaves the inventory.
                if n==1 or x is not self.live[1]:
                    (p/'service.crt').write_text(x.cert['cert'],'ascii')
                if x.old:(p/'previous.crt').write_text(x.old['cert'],'ascii')
                config+=['listen='+x.dns+':'+str(x.port),'certificate=service.crt','trust=issuer.pem']
            inputs=[]
            for parent in x.meta['parents']:
                upstream=self.nodes[parent]
                config+=['','[source.'+parent+']','signature='+parent+'.pem']
                shutil.copyfile(x.work/(parent+'.pem'),p/(parent+'.pem'))
                if upstream.port:
                    config+=['url=https://'+upstream.dns+':'+str(upstream.port)+'/record/'+str(n)]
                else:
                    config.append('record='+parent+'-'+str(n)+'.drop')
                    shutil.copyfile(upstream.work/('release-'+str(n)+'.json'),x.work/(parent+'-'+str(n)+'.drop'))
                inputs.append(upstream.entry())
            (p/'service.conf').write_text('\n'.join(config)+'\n','ascii')
            start=time.time_ns()
            inp=dict(context,local=x.meta.get('data',[None,None])[n-1])
            inp={k:inp[k] for k in x.meta['inputs']}
            source=transactions/(role+'.input.json')
            source.write_bytes(json.dumps(inp,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode())
            response=x.send('process',stage=n,entries=inputs,delivery=base64.b64encode(source.read_bytes()).decode())
            check(response['input']==digest(source),'data delivered')
            response.update(start=start,end=time.time_ns(),pid=x.p.pid)
            target=transactions/(role+'.json')
            shutil.copyfile(x.work/('release-'+str(n)+'.json'),target)
            check(digest(target)==response['transfer'],'release drift')
            if x.port:
                raw,meta=request(x.target(),'/record/'+str(n),x.cert['anchor'])
                check(meta['status']==200 and sha(raw)==response['transfer'],'service release')
                response['readback']=meta
            record.append(response)
        store(out/'technical/services.json',dict(stage=n,registration=digest(self.root/'role-identities.json'),
              workers=record,issuerChange=self.cutover.role if n==2 else None))
        return [x.target() for x in self.live]


def verify_services(root,unit,tool):
    nodes=graph(unit)
    identities=read(root/'role-identities.json')
    check(len(set(identities['signers'].values()))==8,'duplicate signer')
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        for stage in (1,2):
            phase=root/f'round-{stage}'
            trace=read(phase/'technical/services.json')
            check(trace['registration']==digest(root/'role-identities.json'),'unbound enrollment')
            check(len(trace['workers'])==len(nodes),'incomplete graph')
            prior={}
            missing=[s['id'] for s in nodes if s['mode']=='tls'][1]
            for node,receipt in zip(nodes,trace['workers'],strict=True):
                check(set(receipt['readInputs'])<=set(node['inputs']) and set(receipt['readParents'])<=set(node['parents']),'source boundary')
                if node['mode']=='tls':
                    cert=phase/'nodes'/('svc-'+node['id'])/'unit/service.crt'
                    check(cert.is_file()==(stage==1 or node['id']!=missing),'file vs live state')
                role=node['id']
                folder=phase/'nodes'/('svc-'+role)/'unit'
                pub=folder/'signer.pem'
                app=root/'repos'/('svc-'+role)/'apps'/role
                check(digest(app/'worker.mjs')==digest(ROOT/'worker.mjs') and digest(app/(role+'.mjs'))==digest(unit/'services'/(role+'.mjs')),'source binding')
                check(identities['signers'][role]==digest(pub) and identities['registered']<=receipt['start']<=receipt['end'],'timing or pin')
                package=phase/'transactions'/(role+'.json')
                message=read(package)
                data=base64.b64decode(message['payload'],validate=True)
                seal=base64.b64decode(message['signature'],validate=True)
                payload=json.loads(data)
                check((role,stage)==(payload['id'],payload['stage']) and sha(data)==receipt['hash'] and digest(package)==receipt['transfer'],'signature input')
                check(receipt['pid']==read(phase/'scope.json')['hosts']['svc-'+role]['pid'],'process identity')
                source=phase/'transactions'/(role+'.input.json')
                check(set(read(source))==set(node['inputs']) and digest(source)==payload['inputSHA256']==receipt['input'],'signed projection')
                check(payload['parents']=={k:prior[k]['hash'] for k in node['parents']},'parent support')
                check([q['from']for q in receipt['proof']]==node['parents'],'route shape')
                for edge in receipt['proof']:
                    claim=prior[edge['from']]
                    check(claim['end']<=receipt['start'] and claim['transfer']==edge['transfer'] and edge['hash']==claim['hash'],'dependency trace')
                    check(edge['otherKey']=='signature' and edge['misroute']=='sender','identity control')
                    if stage==2:
                        check(edge['stale']=='round','outdated document')
                        if edge['from']==trace['issuerChange']:check(edge['previous'],'prior issuer accepted')
                (tmp/'data').write_bytes(data)
                (tmp/'sig').write_bytes(seal)
                p=sp.run([tool,'pkeyutl','-verify','-pubin','-inkey',pub,'-in',tmp/'data','-sigfile',tmp/'sig','-rawin'],cwd=tmp,env=clean(tmp),capture_output=True,timeout=8)
                check(p.returncode==0,'service signature')
                profile=unit/'services/attested-source.json'
                if profile.is_file() and role==read(profile)['role']:
                    evidence=receipt['sourceAuthority']
                    station=evidence['station']
                    runtime=station['runtime']
                    app=receipt['sourceAuthority']['station']['installed']
                    area=root/'operations/source-attestation'
                    check(digest(area/'reg-book'/'issuer.mjs')==digest(ROOT/'f03_roles/issuer.mjs')==app['issuer.mjs'],'custodian source')
                    check(digest(area/'reg-book'/'sheet.mjs')==digest(unit/'services'/(role+'.mjs'))==app['sheet.mjs'],'business source')
                    check(station['publicKey'].encode()==pub.read_bytes() and station['uid']==station['gid']==23101 and
                          runtime['network']=='none' and runtime['readonly'] and not runtime['ports'],'issuer boundary')
                    check(evidence['source']==receipt['input'] and evidence['envelope']==receipt['transfer'] and evidence['duplicateIdentical'],'issued envelope')
                    from f03_roles.carrier import LOCAL_IMAGES
                    check(runtime['image']==LOCAL_IMAGES['node'],'issuer image changed')
                    closed=read(area/'closed.json')
                    check(closed['cid']==runtime['cid'] and closed['exit_code']==0 and closed['absent_after_exit'],'persistence or shutdown')
                decisions=unit/'services/attested-decisions.json'
                if decisions.is_file() and role in read(decisions):
                    from f03_roles.decision import verify_decision
                    verify_decision(root,unit,node,receipt,prior,stage,pub,read(decisions)[role])
                prior[role]=receipt
