"""Local synthetic workspace. No product, scanner, stored keys, fixed ports or target argument."""
from pathlib import Path
import sys,ssl,shutil,tempfile,contextlib,json,argparse,re
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from operations import read,save,check,digest,safe,csv_rows
from local_crypto import Local,assays,file_set,verify_detached
from fleet import Pool
from mechanisms import volumes

def signatures(c,folder,out):
    for row in csv_rows(folder/'reports.csv'):
        save(out/'reports'/(safe(row['batch'])+'.json'),row)
    return assays(c,folder)

def archival(c,folder,out):
    volumes(folder,out,None)
    return file_set(c,'volumes',folder,out)

def wrap(c,folder,out):
    from operations import documents
    documents(folder,out,None)
    shutil.copyfile(folder/'invoice.txt',out/'invoice.txt')
    c.pair("invoice","RSA3072")
    c.certificate("invoice","document")
    for row in csv_rows(folder/"file-layout.csv"):
        c.place(row["round"],row["node"],row["label"])
    return [c.sign("invoice",(out/"invoice.txt").read_bytes())]

def transfer(c,folder,out):
    for row in csv_rows(folder/'journal.csv'):
        if row['domain']=='live' and row['outcome']=='valid':
            save(out/'journal'/(safe(row['context'])+'.json'),row)
    return file_set(c,'handoff',folder,out)

MAKERS={'assays':signatures,'volumes':archival,'handoff':transfer,'documents':wrap}

def hashes(p):
    return {f.relative_to(p).as_posix():digest(f.read_bytes()) for f in sorted(p.rglob('*')) if f.is_file()}

class Environment:
    def __init__(self,case,tool,report):
        self.case=safe(case)
        self.src=ROOT/'cases'/self.case
        check(self.src.parent==ROOT/'cases' and not self.src.is_symlink(),'case')
        self.spec=read(self.src/'environment.json')
        self.program=tool.resolve()
        check(self.program.is_file() and self.program.name.lower() in ('openssl','openssl.exe'),'openssl')
        self.out=report.resolve()
        check(not self.out.is_relative_to(ROOT) and not self.out.exists(),'new output required')
        self.live={}
        self.current=0
    def launch(self,secret):
        self.out.mkdir(parents=True)
        c=Local(self.program,secret,self.out)
        c.authority()
        mech=self.spec['mechanism']
        signatures=MAKERS[mech](c,self.src,self.out)
        shutil.copyfile(secret/'issuer.pem',self.out/'lab-issuer.pem')
        for alias,node,alg,group,periods in self.spec['services']:
            safe(alias);safe(node)
            check(alias not in self.live and group in ('prime256v1','X25519'),'bad profile')
            if alias not in c.keys:
                c.pair(alias,alg);c.certificate(alias,'server')
            check(alg==c.keys[alias]['algorithm'],'service/installed leaf mismatch')
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            ctx.set_ecdh_curve(group)
            ctx.load_cert_chain(secret/(alias+'.crt'),secret/(alias+'.key'))
            self.live[alias]=self.pool.reserve(node,alias,alias+'.test',(secret/(alias+'.crt'),secret/(alias+'.key'),771,-1,group))
        self.keys=c.keys
        self.crypto=dict(tool=c.version,keys=c.keys,signatures=signatures)
        save(self.out/'crypto.json',self.crypto)
        count=verify_detached(self.program,mech,self.src,self.out,self.crypto)
        save(self.out/'startup.json',dict(case=self.case,source=hashes(self.src),verified=count,services=[
            dict(alias=k,name=v.name,port=v.port,addr=v.ip,cert=self.keys[k]['cert_sha256']) for k,v in self.live.items()]))
    @contextlib.contextmanager
    def start(self):
        try:
            with tempfile.TemporaryDirectory(prefix='synthetic-') as tmp:
                self.launch(Path(tmp))
            check(not Path(tmp).exists(),'temporary keys remain')
            yield self
        finally:
            for server in self.live.values():server.close()
            if (self.out/'startup.json').exists():
                save(self.out/'stopped.json',dict(temporary_keys_removed=not Path(tmp).exists(),all_closed=all(s.done for s in self.live.values()),connections={k:len(s.calls) for k,s in self.live.items()}))
    def step(self,n):
        check(n in (1,2) and n==self.current+1,'round order')
        phase=str(n)
        root=self.out/('r'+phase)
        origin=self.out/'public'/phase
        if origin.exists():shutil.copytree(origin,root/'nodes')
        else:(root/'nodes').mkdir(parents=True)
        if self.spec.get('routes'):
            front={}
            for row in csv_rows(self.src/'routes.csv'):
                if row['round']!=phase:continue
                check(re.fullmatch(r'[a-z0-9/-]+',row['path']) and '..' not in row['path'],'route')
                target=self.live[row['destination']]
                front.setdefault((row['node'],row['listener']),[]).append(
                  '  location /'+row['path']+' { proxy_pass https://'+target.name+':'+str(target.port)+'; }')
            for (node,listener),locations in front.items():
                dirpath=root/'nodes'/safe(node)/'nginx'
                dirpath.mkdir(parents=True)
                head=('  listen '+self.pool.host(node).ip+':'+str(self.live[listener].port)+' ssl;\n  server_name '+self.live[listener].name+';') if listener else '  listen '+self.pool.host(node).ip+':'+str(int(self.spec['config_ports'][node]))+';'
                (dirpath/'nginx.conf').write_text('\n'.join(['events {}','http {',' server {',head,*locations,' }','}'])+'\n',encoding='ascii')
        for period,node,rel in self.spec['config']:
            if phase!=period:continue
            p=self.src/rel
            check(p.resolve().is_relative_to(self.src) and p.suffix in ('.json','.toml','.conf'),'config')
            shutil.copyfile(p,root/'nodes'/safe(node)/p.name)
        if n==1:shutil.copytree(self.src/'code',root/'sources')
        verified={}
        for k,node,alg,group,rounds in self.spec['services']:
            if phase not in rounds:continue
            s=self.live[k]
            check(s.host.name==node,'listener ownership')
            verified[k]=s.check(self.out/'lab-issuer.pem')
            check(verified[k]==self.keys[k]['cert_sha256'],'TLS identity')
        targets=[self.live[k].target for k in verified]
        save(root/'scope.json',dict(round=n,targets=targets,verified=verified,not_sampled=sorted(set(self.live)-set(verified)),files=hashes(root)))
        self.current=n
        return root,targets

def verify(case,program,dst):
    src=ROOT/'cases'/safe(case)
    start=read(dst/'startup.json')
    check(case==start['case'] and hashes(src)==start['source'],'inputs changed')
    end=read(dst/'stopped.json')
    check(end['all_closed'] and end['temporary_keys_removed'] and not list(dst.rglob('*.key')),'cleanup')
    spec=read(src/'environment.json')
    ct=read(dst/'crypto.json')
    count=verify_detached(program,spec['mechanism'],src,dst,ct)
    placements=csv_rows(src/'file-layout.csv')
    for row in placements:
        p=dst/('r'+row['round'])/'nodes'/row['node']/(row['label']+'.crt')
        expected=ct['keys'][row['label']]
        check(digest(ssl.PEM_cert_to_DER_cert(p.read_text('ascii')))==expected['cert_sha256'] and expected['algorithm']==row['algorithm'],'certificate placement')
    totals=[]
    for n in ('1','2'):
        root=dst/('r'+n);scope=read(root/'scope.json')
        check({k:v for k,v in hashes(root).items() if k!='scope.json'}==scope['files'],'changed material')
        service_set={k for k,_,_,_,rounds in spec['services'] if n in rounds}
        check(scope['verified']=={k:ct['keys'][k]['cert_sha256'] for k in service_set},'coverage')
        totals.append(len(service_set))
    return dict(case=case,signatures=count,files=len(placements),checked_services=totals,collector='not part of environment self-check',reset=True)

