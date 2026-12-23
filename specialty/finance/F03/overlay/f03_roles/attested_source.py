"""Private software signing station, connected to the canonical original handoff."""
from contextlib import ExitStack
from types import SimpleNamespace
from pathlib import Path
from hashlib import sha256
import base64,json
from f03_roles.carrier import Role,LOCAL_IMAGES,resolve_images,check

hashbytes=lambda b:sha256(b).hexdigest()
digest=lambda p:hashbytes(p.read_bytes())
text=lambda x:json.dumps(x,ensure_ascii=False,separators=(',',':')).encode('utf8')
decode=lambda x:base64.b64decode(x,validate=True)
encode=lambda b:base64.b64encode(b).decode()

class Issuer:
    def __init__(self,root,unit,station):
        self.role=station.role
        self.stack=ExitStack()
        self.root=root
        check(not station.meta['parents'],'issuer must be a source')
        opts=SimpleNamespace(isolated=True,python_image=LOCAL_IMAGES['python'],node_image=LOCAL_IMAGES['node'])
        images=resolve_images(opts)
        mount=root/'operations'/'source-attestation'
        app=mount/'reg-book'
        app.mkdir(parents=True,exist_ok=False)
        index={}
        for name,b in {'sheet.mjs':(unit/'services'/(self.role+'.mjs')).read_bytes(),
                       'policy.json':text({'role':self.role}),'issuer.mjs':Path(__file__).with_name('issuer.mjs').read_bytes()}.items():
            with (app/name).open('xb') as f:f.write(b)
            index[name]=hashbytes(b)
        try:
            self.signer=Role(self.stack,mount,'reg-book',opts,images,index,node_spec=(23101,'issuer.mjs'))
            boot=self.signer.info
            self.pub=boot['publicKey']
            check(boot['gid']==boot['uid']==23101 and boot['runtime']['network']=='none' and
                  self.pub.startswith('-----BEGIN PUBLIC KEY-----'),'issuer identity')
        except BaseException:
            self.stack.close()
            raise

    def record(self,n,delivery):
        call=self.signer.call
        req={'op':'issue','role':self.role,'stage':n,'delivery':delivery}
        raw=decode(delivery)
        issued=call(req)
        check(issued.get('clock')==n and issued.get('repeat') is False,'issuance failed')
        check(call(req)==dict(issued,repeat=True),'duplicate should return identical result')
        work=issued['body']
        check(set(work)=={'payload','signature'} and len(decode(work['signature']))==64,'response type')
        doc=json.loads(decode(work['payload']))
        check(doc==dict(id=self.role,stage=n,parents={},inputSHA256=hashbytes(raw),result=dict(rows=json.loads(raw)['context']['custodyDesk'])),'content')
        proof=dict(station=self.signer.info,source=hashbytes(raw),envelope=hashbytes(text(work)),
                   duplicateIdentical=True)
        return work,proof

    def close(self):
        self.stack.close()
        with (self.root/'operations/source-attestation/closed.json').open('x',encoding='utf8') as f:
            json.dump(self.signer.info['runtime'],f,sort_keys=True)
