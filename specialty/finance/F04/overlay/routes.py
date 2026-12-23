"""Local record publication and independent readback through named TLS channels."""
import ssl,shutil,subprocess,base64,json,copy,os,time,hashlib,csv,hmac,ipaddress
from pathlib import Path
from secrets import token_hex
from origin_revalidation import evidence as origin_evidence, path_for
from fleet import ROOT,read,store,digest,check,clean,sha
from host import request
from sites import contrast

def b64(raw):return base64.b64encode(raw).decode('ascii')
def un(value):return base64.b64decode(value,validate=True)
def row(txt):return [s for s in txt.split(';') if s.strip()]
def add(old,value):return ';'.join(dict.fromkeys(row(old)+[value]))
def run(args,data,cwd):
    begin=time.time_ns()
    with subprocess.Popen(args,cwd=cwd,env=clean(cwd),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as task:
        try: out,err=task.communicate(json.dumps(data,ensure_ascii=False).encode(),timeout=26)
        except subprocess.TimeoutExpired:
            task.kill();task.communicate();raise
        check(task.returncode==0,('archive program',args[0].name,err[:165]))
        return json.loads(out),dict(pid=task.pid,start=begin,end=time.time_ns(),exit=task.returncode)
def channel_root(work,role):return work/'apps'/role
def serialize(data):return json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()
def sha_bytes(value):return sha(un(value))
def flip(value):
    data=un(value)
    return b64(bytes([data[0]^1])+data[1:])
def packet_policy(n,dns,link,slot,upstream):
    # Read-only mirrors use either a named upstream or a locally cached edition.
    if link=='cache' and slot==1:return 'cached'
    if link=='private' and slot==0:return 'select'
    if link=='partial' and slot==1 and n==2:return 'cached'
    if link=='live' and slot==0 and n==1:return 'cached'
    return 'proxied'
class Channels:
    def __init__(self,pool,unit,root,package):
        self.pool=pool;self.flow=pool.flow;self.unit=unit;self.root=root
        self.package=package
        self.spec=spec=read(unit/'channels.json')
        self.systems=[self.flow['from'],self.flow['to']]
        self.edge=pool.host(spec['edge'])
        self.front=pool.reserve(self.edge.name,'virtual',spec['edge']+'.test')
        self.apps=[];self.backends=[]
        for slot,profile in enumerate(spec['channels']):
            owner=pool.host(profile['mirror'])
            backend=pool.reserve(owner.name,'report',profile['mirror']+'.'+spec['domain']+'.test')
            self.backends.append(backend)
            dest=channel_root(owner.work,profile['name'])
            dest.mkdir(parents=True)
            source='archive.go' if slot else 'issuer.mjs'
            shutil.copyfile(ROOT/'archive'/source,dest/source)
            if slot==0:
                shutil.copyfile(unit/'channels.json',dest/'channels.json')
            else:
                (dest/'go.mod').write_text('module '+profile['name']+'.test/records\ngo 1.26.0\n','ascii')
            shutil.copytree(dest,channel_root(root/'repos'/owner.name,profile['name']))
            self.apps.append(dest)
        self.executable=package/'readback.elf'
        self.image=read(package/'readback.json')
        check(digest(self.executable)==self.image['sha256'],'archive build')
        self.facets=[p['name']+'.'+spec['domain']+'.test' for p in spec['channels']]
        self.role=spec['change']
        self.link=spec['link']
        # Provision verification keys once, before any record is produced.
        private=pool.plant.folder
        self.registered={}
        self.identities={}
        trust=root/'authorities'
        trust.mkdir()
        for i,m in enumerate(spec['channels']):
            key='control'+str(i)+'.key'
            kind={'rsa':['RSA','-pkeyopt','rsa_keygen_bits:2048'],'ec':['EC','-pkeyopt','ec_paramgen_curve:prime256v1'],'ed':['ED25519']}[m['method']]
            pool.plant.cmd('genpkey','-algorithm',*kind,'-out',key)
            self.identities[m['name']]=(private/key).read_text('ascii')
            public=pool.plant.cmd('pkey','-in',key,'-pubout','-outform','DER').stdout
            (trust/(m['name']+'.der')).write_bytes(public)
            self.registered[m['name']]=sha(public)
        store(trust/'pins.json',dict(issued_at=time.time_ns(),keys=self.registered))
    def register(self,folder):
        def table(file):
            with (folder/file).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.reader(f))
        def save(file,rows):
            with (folder/file).open('w',encoding='utf8',newline='') as f:csv.writer(f,lineterminator='\n').writerows(rows)
        # Register shared operations once for each team. A subset omit a service alias.
        for file in ('cmdb-export.csv','amendment.csv'):
            head,*data=table(file)
            for values in data:
                if values[0] not in self.systems:continue
                i=self.systems.index(values[0])
                name=self.spec['channels'][i]['name'];back=self.backends[i]
                if 'Hosts' in head:
                    idx=head.index('Hosts')
                    values[idx]=add(add(values[idx],back.host.name),self.edge.name)
                if 'Repositories' in head:
                    idx=head.index('Repositories')
                    values[idx]=add(values[idx],back.host.name+':/apps/'+name)
                    if i==0:values[idx]=add(values[idx],self.pool.sender.name+':/apps/'+self.spec['domain']+'-aggregate')
                if 'Endpoints' in head:
                    idx=head.index('Endpoints');values[idx]=add(values[idx],back.address)
                    if i!=1 or self.link!='private':
                        values[idx]=add(values[idx],self.facets[i]+':'+str(self.front.port))
            if file=='cmdb-export.csv':
                # Operations and the archive team export the same system in separate rows.
                if 'Owner' not in head:
                    head.append('Owner')
                    for v in data:v.append('')
                own=head.index('Owner')
                for v in data:
                    if v[0]==self.systems[0] and not v[own]: v[own]=self.spec['domain']+' operations'
                if all(v[own] for v in data):
                    next(v for v in data if v[0]==self.systems[1])[own]=''
                slot=int(self.spec['link'] in ('partial','cache'))
                parent=next(v for v in data if v[0]==self.systems[slot])
                sibling=parent.copy()
                mirror=self.backends[slot]
                # Move just the archive node and its locators to the sibling record.
                for label in ('Hosts','Endpoints','Repositories'):
                    idx=head.index(label)
                    entries=row(parent[idx])
                    archive=[e for e in entries if e in (mirror.host.name,mirror.address) or e.startswith(mirror.host.name+':/')]
                    check(len(archive)==1,'archive location must be disjoint')
                    sibling[idx]=';'.join(archive)
                    parent[idx]=';'.join(e for e in entries if e not in archive)
                if self.link in ('private','join'):data.insert(0,sibling)
                else:data.append(sibling)
            save(file,[head]+data)
        names=table('names.csv')
        for dns in self.facets:names.append([dns,self.edge.ip])
        for back in self.backends:names.append([back.name,back.ip])
        save('names.csv',[names[0]]+[list(x) for x in sorted(set(map(tuple,names[1:]))) if x[0]!=self.front.name])
    def certificates(self,n):
        history=self.role
        common=(history=='share' or history=='merge' and n==2 or history=='divide' and n==1)
        faces=[]
        for i in range(2):
            s=0 if common else i
            names=self.facets if common else [self.facets[i]]
            if common and history=='share':names=['*.'+self.spec['domain']+'.test']
            gen=2 if (n==2 and history in ('roll','replace','merge','divide')) else 1
            keyid='frontkey'+str(s)+(str(gen) if history in ('divide','merge','replace') else '')
            if history=='reuse':keyid='sharedOperator'
            issuer='B' if (history=='roll' and n==2 or history=='reuse' and s==1) else 'A'
            faces.append(self.pool.plant.leaf('V'+str(s)+str(gen),'site',keyid,issuer,names,'EC',names[0]))
        return faces
    def sub(self,n,dest):
        incoming=dest/'exchange/document.json';response=dest/'exchange/result.json'
        data=dict(identities=self.identities,outgoing=b64(incoming.read_bytes()),received=b64(response.read_bytes()),round=n)
        bundle,issue=run([self.pool.node,self.apps[0]/'issuer.mjs'],data,self.apps[0])
        return bundle,issue
    def consume(self,n,dest,bundle,issue,received,when):
        incoming=dest/'exchange/document.json';response=dest/'exchange/result.json'
        work=[]
        for i,source in enumerate(bundle):
            spec=self.spec['channels'][i]
            packet=json.loads(received[i])
            job=dict(packet=packet,**source['handover'],issuer=self.registered[spec['name']],stage=n,expected=spec['name'])
            work.append(job)
            wrong=copy.deepcopy(job);wrong['packet']['sealed']=flip(packet['sealed']);work.append(wrong)
            work.append(dict(job,master=flip(job['master'])))
            work.append(dict(job,stage=3-n))
            work.append(dict(job,expected=self.spec['channels'][1-i]['name']))
            work.append(dict(job,issuer=self.registered[self.spec['channels'][1-i]['name']]))
        check(digest(self.executable)==self.image['sha256'],'changed readback')
        answers,consume=run([self.executable],work,self.apps[1])
        consume.update(received=when,from_wire=[sha(x) for x in received],registered=digest(self.root/'authorities/pins.json'))
        files=[]
        for i,source in enumerate(bundle):
            ok,*rejected=answers[i*6:(i+1)*6]
            check([r.get('error') for r in rejected]==['signature','seal','stage','audience','issuer'],'unseparated rejection')
            check(ok['digest']==source['digest'] and ok['proof']==source['proof'],'cross-runtime disagreement')
            packet=source['packet']
            claim=source['record']
            doc=read(incoming)['document'] if i==0 else read(response)
            check(claim['field']==self.spec['channels'][i]['field'] and doc[claim['field']]==claim['value'],'selected field')
            files.append(dict(packet=packet,content=claim,outcome=ok,controls=rejected))
        native=dest/'software'/self.backends[1].host.name/'archive';native.mkdir(parents=True)
        shutil.copyfile(self.executable,native/self.executable.name)
        return dict(issuance=issue,readback=consume,build=self.image,items=files)
    def supply(self,n,dest):
        bundle,issuance=self.sub(n,dest)
        received=[]
        def material(h,volume):
            path=dest/'nodes'/h.name/volume;path.mkdir(parents=True)
            local=h.work/volume
            if local.exists():local.rename(h.work/('retired-'+volume+'-'+str(n)))
            return path
        def deploy(h,vol):
            shutil.copytree(vol,h.work/vol.name)
        sites=material(self.edge,'virtual')
        conf=sites/'nginx/conf.d';conf.mkdir(parents=True)
        (sites/'nginx/nginx.conf').write_text('events {}\nhttp { include conf.d/*.conf; }\n','ascii')
        faces=self.certificates(n);routes=[];options={};inv=[]
        hosts=[self.edge]
        revalidation=None
        for slot,back in enumerate(self.backends):
            profile=self.spec['channels'][slot];item=bundle[slot]
            dns=self.facets[slot];record=faces[slot]
            body=serialize(item['packet'])
            check(len(body)<200000,'local envelope limit')
            origin=record if self.role=='share' else self.pool.plant.leaf('O'+str(slot),'server','replica'+str(slot),'B',[back.name],'EC',back.name)
            directory=material(back.host,'archive')
            hosts.append(back.host)
            shutil.copyfile(origin['chain'],directory/'channel.pem')
            (directory/'identity.der').write_bytes(un(item['packet']['publicKey']))
            (directory/'identity.pub').write_text('-----BEGIN PUBLIC KEY-----\n'+base64.encodebytes(un(item['packet']['publicKey'])).decode()+'-----END PUBLIC KEY-----\n',encoding='ascii')
            store(directory/'client.json',dict(service=profile['name'],port=back.port,algorithm=item['packet']['algorithm'],kdf=item['packet']['kdf']))
            deploy(back.host,directory)
            back.der=origin['meta']['cert']
            def tls(credential):
                return dict(chain=credential['chain'].read_text('ascii'),key=credential['key'].read_text('ascii'),stage=n)
            backend=dict(**tls(origin),body=b64(body),curve='prime256v1' if slot==1 else '')
            policy=packet_policy(n,dns,self.link,slot,back.name)
            option=tls(record)
            if n==2 and self.unit.name=='F04' and policy=='cached' and profile['name']=='claims-review':
                check(revalidation is None and self.link=='partial','unexpected local origin pair')
                mark=token_hex(16)
                backend['revalidation']={'token':mark}
                option['revalidation']={'token':mark,'source':back.peer,'trust':origin['ca'].read_text('ascii')}
                revalidation=(slot,mark)
            back.host.send('sites',alias=back.role,mapping={back.name:backend})
            if policy=='cached':
                option['body']=b64(body)
                directive='root /srv/editions;'
            else:
                option.update(origin=back.peer,trust=origin['ca'].read_text('ascii'))
                directive='proxy_pass https://'+back.address+';'
            options[dns]=option
            leaf=dns+'.pem'
            shutil.copyfile(record['chain'],sites/leaf)
            text='server {\n listen '+self.edge.ip+':'+str(self.front.port)+' ssl;\n server_name '+dns+';\n ssl_certificate /srv/'+leaf+';\n ssl_certificate_key /run/keys/'+dns+'.key;\n location /archive/ { \n  '+directive+'\n }\n}\n'
            if policy!='select':(conf/(profile['name']+'.conf')).write_text(text,encoding='ascii')
            # An out-of-service declaration deliberately stays outside the active include.
            else:(sites/'files.available').write_text('inventory at effective date\n',encoding='ascii')
            if policy=='cached':
                paused=sites/'sites-available';paused.mkdir(exist_ok=True)
                (paused/(profile['name']+'.conf')).write_text(text.replace(directive,'proxy_pass https://'+back.address+';'),'ascii')
            target=dict(ip=self.edge.ip,port=self.front.port,dns=dns,der=record['meta']['cert'])
            present=not (self.link=='partial' and slot==1 and n==2)
            if present:inv.append(dict(**target,node=self.edge.name,alias='virtual'))
            inv.append(dict(**back.peer,node=back.host.name,alias=back.role))
            routes.append(dict(peer=target,upstream=back.peer,policy=policy,sampled=present,leaf=record['meta'],origin_leaf=origin['meta']))
        deploy(self.edge,sites)
        self.edge.send('sites',alias='virtual',mapping=options)
        for slot,r in enumerate(routes):
            peer=r['peer']
            trust=faces[slot]['ca']
            raw,reply=request(peer,'/archive/'+str(n),trust)
            check(reply['status']==200 and raw==serialize(bundle[slot]['packet']),'incorrect virtual route')
            received.append(raw)
            r.update(reply=reply,controls=contrast(peer,self.facets[1-slot],trust,n,request))
        issued=self.consume(n,dest,bundle,issuance,received,time.time_ns())
        issued.update(routes=routes,requests=self.edge.send('traffic',alias='virtual'),origins=[b.host.send('traffic',alias='report') for b in self.backends])
        if revalidation is not None:
            slot,token=revalidation
            route=routes[slot]
            backend=self.backends[slot]
            original=[entry for entry in issued['requests'] if entry['name']==route['peer']['dns']]
            check([entry['status'] for entry in original]==[200,421,404],'normal claims read changed')
            path=path_for(token)
            _,readback=request(route['peer'],path,faces[slot]['ca'])
            _,duplicate=request(route['peer'],path,faces[slot]['ca'])
            edge_after=self.edge.send('traffic',alias='virtual')
            source_after=backend.host.send('traffic',alias='report')
            edge_before=issued['requests']
            source_before=issued['origins'][slot]
            check(edge_after[:len(edge_before)]==edge_before and source_after[:len(source_before)]==source_before,
                  'normal journals changed after isolated readback')
            proof=origin_evidence(route,original[0],source_before,token,readback,duplicate,
                                  edge_after[len(edge_before):],source_after[len(source_before):])
            store(dest/'technical/f04-cache-origin-revalidation.json',proof)
        return inv,issued
