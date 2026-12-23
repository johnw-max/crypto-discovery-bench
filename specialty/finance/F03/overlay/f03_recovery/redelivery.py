"""Native institution role flow. All targets are reserved on our disposable loopback host."""
import base64,shutil,ssl
from pathlib import Path
from chain import authority,issue
from fleet import check,read,store,digest,files,ROOT
HERE=Path(__file__).resolve().parent

class Redelivery:
    def __init__(self,rec):
        self.rec=rec
        self.pool=rec.pool
        self.sender=rec.hold.host
        self.sink=rec.archive
        self.repos=[]
        for host,names,role in ((self.sender,('publish.mjs','dispatch.mjs'),'receipt-hold'),(self.sink,('receive.py','consume.py'),'retained-reports')):
            directory=Path('apps')/role
            for name in names:
                src=(HERE if name in ('publish.mjs','receive.py') else ROOT)/name
                for root in [host.work,rec.root/'repos'/host.name]:
                    folder=root/directory
                    folder.mkdir(exist_ok=True,parents=True)
                    check(not (folder/name).exists(),'entry already installed')
                    shutil.copyfile(src,folder/name)
                self.repos.append((rec.root/'repos'/host.name/directory/name).relative_to(rec.root).as_posix())
        (self.sender.work/'inbox').mkdir()
        self.pub=self.sink.work/'sender.pem'
        self.pub.write_text(self.sender.send('signer')['public'],'ascii')
        self.authority=authority(self.pool,rec.key_home,'hold-ledger-ca')
        shutil.copyfile(self.authority[0],self.sink.work/'authority.pem')
        self.dns='receipt-index.f03.test'
        self.endpoint=self.pool.reserve('n983','redelivery',self.dns)
        self.leaf=None

    def stage(self,n,out):
        a,b=self.sender,self.sink
        e=self.endpoint
        source=out/'transactions'
        for role in self.rec.hold.roles:
            shutil.copyfile(source/(role+'.json'),a.work/'inbox'/(role+'.json'))
        cash=source/'cash-wire.json'
        key=out/'nodes/svc-cash-wire/unit/signer.pem'
        check(digest(key)==read(self.rec.root/'role-identities.json')['signers']['cash-wire'],'cash source key')
        # Same settlement input, independently checked for the archive before admitting it.
        packet=read(cash)
        (b.work/'wire').write_bytes(base64.b64decode(packet['payload'],validate=True))
        (b.work/'wire.sig').write_bytes(base64.b64decode(packet['signature'],validate=True))
        self.rec.invoke('authenticate receipt evidence at report desk',[self.rec.ssl,'pkeyutl','-verify','-pubin','-inkey',key,
            '-in',b.work/'wire','-sigfile',b.work/'wire.sig','-rawin'],b.work)
        shutil.copyfile(cash,b.work/'cash-current.json')
        p=self.rec.key_home/f'hold-{n}'
        p.mkdir()
        self.leaf=issue(self.pool,p,self.authority,[self.dns])
        crt=p/(self.dns+'.crt')
        v=int(ssl.TLSVersion.TLSv1_3)
        e.activate([crt,self.leaf['file'],v,v,None])
        post=a.send('publish',alias=e.role,stage=n,entry='apps/receipt-hold/publish.mjs',input=dict(stage=n,name=a.name,data=dict(stage=n)))
        gotten=b.send('receive',stage=n,peer=e.peer,sender=a.name,entry='apps/retained-reports/receive.py',
                      hash=post['payload'],context=dict(stage=n))
        check(gotten['signature_verified'] and gotten['delivery']['der']==e.der,'unverified archive intake')
        check((a.work/'outbox.json').read_bytes()==(b.work/'inbox.json').read_bytes(),'wire mismatch')
        check(gotten['response']['book']==digest(source/'dvp-book.json'),'report mismatch')
        volume=read(out/'volumes.json')
        capture={}
        for host,material in [(a,[('outbox.json',a.work/'outbox.json'),('service.crt',crt),('issuer.crt',self.authority[0])]),
            (b,[(name,b.work/name) for name in ('inbox.json','verified','signature','sender.pem','receipt-index.sqlite','cash-current.json')])]:
            area='redelivery'
            dest=out/'nodes'/host.name/area
            dest.mkdir()
            for name,file in material:shutil.copyfile(file,dest/name)
            volume['selected'].setdefault(host.name,[]).append(area)
            volume['retained'].setdefault(host.name,{})[area]=capture[host.name]=files(dest)
        store(out/'volumes.json',volume)
        peer=dict(e.peer,node=a.name,alias=e.role)
        store(out/'technical/f03-redelivery.json',dict(run=self.rec.runid,stage=n,source=a.name,sink=b.name,
           source_pid=a.p.pid,receiver_pid=b.p.pid,evidence=capture,published=post,received=gotten,peer=peer,
           hold=digest(out/'technical/f03-receipt-hold.json'),installed={path:digest(self.rec.root/path) for path in self.repos}))
        return peer
