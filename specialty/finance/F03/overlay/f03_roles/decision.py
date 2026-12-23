"""Execute only native per-role rules on authenticated original inputs, using pinned upstream signatures."""
from contextlib import ExitStack
from types import SimpleNamespace
from pathlib import Path
import json
from f03_roles.attested_source import hashbytes,text,encode,decode
from f03_roles.carrier import Role,LOCAL_IMAGES,resolve_images,check

class Decision:
    def __init__(self,root,unit,station,uid):
        check(station.meta['parents'],'decision requires inputs')
        self.role=station.role
        self.parents=station.meta['parents']
        self.work=station.work
        self.root=root
        self.stack=ExitStack()
        self.mount=root/'operations'/'decision-zones'
        app=self.mount/self.role
        app.mkdir(parents=True,exist_ok=False)
        info=dict(role=self.role,parents=self.parents,inputs=station.meta['inputs'])
        data={'decision-rule.mjs':(unit/'services'/(self.role+'.mjs')).read_bytes(),
              'role.json':text(info),'decision.mjs':Path(__file__).with_name('decision.mjs').read_bytes()}
        for name,body in data.items():
            with (app/name).open('xb') as f:f.write(body)
        opts=SimpleNamespace(isolated=True,python_image=LOCAL_IMAGES['python'],node_image=LOCAL_IMAGES['node'])
        try:
            self.actor=Role(self.stack,self.mount,self.role,opts,resolve_images(opts),{k:hashbytes(b) for k,b in data.items()},node_spec=(uid,'decision.mjs'))
            boot=self.actor.info
            self.pub=boot['publicKey']
            check(boot['uid']==boot['gid']==uid and boot['runtime']['network']=='none','isolated role')
        except BaseException:
            self.stack.close()
            raise

    def pin(self):
        pins={p:(self.work/(p+'.pem')).read_bytes() for p in self.parents}
        self.pins={k:hashbytes(b) for k,b in pins.items()}
        register=dict(op='register',pins={k:b.decode('ascii') for k,b in pins.items()})
        check(self.actor.call(register)==dict(identity=self.pins),'wrong upstream identity')

    def record(self,n,delivery):
        call=self.actor.call
        files=lambda phase,k:(self.root/f'round-{phase}'/'transactions'/(k+'.json')).read_bytes()
        raw={k:files(n,k) for k in self.parents}
        packets={k:encode(b) for k,b in raw.items()}
        req=dict(op='process',role=self.role,stage=n,input=delivery,parents=packets)
        issued=call(req)
        expected={k:hashbytes(b) for k,b in raw.items()}
        check(issued.get('clock')==n and issued.get('repeated') is False and issued['seen']==expected,'acknowledgement')
        check(call(req)==dict(issued,repeated=True),'duplicate changed')
        work=issued['body']
        proof=dict(station=self.actor.info,source=hashbytes(decode(delivery)),envelope=hashbytes(text(work)),
                   originals=issued['seen'],pins=self.pins,clock=n,duplicateIdentical=True)
        return work,proof

    def close(self):
        self.stack.close()
        with (self.mount/(self.role+'-closed.json')).open('x',encoding='utf8') as f:
            json.dump(self.actor.info['runtime'],f,sort_keys=True)

def verify_decision(root,unit,node,receipt,prior,stage,pub,uid):
    role=node['id']
    area=root/'operations/decision-zones'
    profile=dict(role=role,parents=node['parents'],inputs=node['inputs'])
    expected={'decision.mjs':Path(__file__).with_name('decision.mjs').read_bytes(),'role.json':text(profile),
              'decision-rule.mjs':(unit/'services'/(role+'.mjs')).read_bytes()}
    evidence=receipt['sourceAuthority']
    boot=evidence['station']
    runtime=boot['runtime']
    check(boot['installed']=={k:hashbytes(b) for k,b in expected.items()} and all((area/role/k).read_bytes()==b for k,b in expected.items()),'deployed application')
    check(boot['publicKey'].encode()==pub.read_bytes() and boot['uid']==boot['gid']==runtime['uid']==uid and boot['role']==role,'employee identity')
    check(runtime['image']==LOCAL_IMAGES['node'] and runtime['network']=='none' and runtime['readonly'] and not runtime['ports'] and runtime['mount']==role,'isolation')
    check(evidence['source']==receipt['input'] and evidence['envelope']==receipt['transfer'] and evidence['clock']==stage and evidence['duplicateIdentical'],'decided record')
    check(evidence['originals']=={k:prior[k]['transfer'] for k in node['parents']},'parent copies')
    check(evidence['pins']=={k:hashbytes((pub.parent/(k+'.pem')).read_bytes()) for k in node['parents']},'enrollment')
    closed=json.loads((area/(role+'-closed.json')).read_bytes())
    check(closed==dict(runtime,exit_code=0,absent_after_exit=True),'cleanup')
