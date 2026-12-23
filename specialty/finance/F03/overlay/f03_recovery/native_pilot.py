"""F03 formal limited pilot confirmation and authorized final receipt."""
from pathlib import Path
import json
import shutil
from fleet import check,digest,files,read,store


class Pilot:
    def __init__(self,recovery):
        self.r=recovery
        self.confirm=recovery.pool.host("n611")
        self.issue=recovery.pool.host("n418")
        self.registrar=recovery.key_home/"pilot-authority.key"
        self.module={}
        for host,component in [(self.confirm,"pilot-custody"),(self.issue,"pilot-final-receipt")]:
            code=recovery.root/"repos"/host.name/"apps"/component
            code.mkdir(parents=True)
            self.module[host.name]=code/"limited_pilot.mjs"
            shutil.copyfile(Path(__file__).resolve().parent/"limited_pilot.mjs",self.module[host.name])

    def stage(self,n,out):
        identity=self.r.identity
        a=self.confirm.work
        b=self.issue.work
        if n==1:
            identity.issue_key(self.registrar,a/"pilot-authority.pem")
            identity.issue_key(a/"pilot-confirmation.key",b/"pilot-confirmation.pem")
            identity.issue_key(b/"trial-issuer.key",b/"trial-issuer.pem")
        custody=out/"transactions/custody-desk.json"
        accepted=out/"transactions/dvp-book.json"
        combined=read(self.r.root/"role-identities.json")["signers"]
        for role,path in [("custody-desk",a/"custody.pem"),("dvp-book",b/"settlement.pem")]:
            offered=out/f"nodes/svc-{role}/unit/signer.pem"
            check(digest(offered)==combined[role],"native pilot signer differs from registry")
            shutil.copyfile(offered,path)
        confirm=[self.r.node,self.module["n611"],"confirm",str(n),custody]
        publish=[self.r.node,self.module["n418"],"publish",str(n),accepted]
        local=a/f"pilot-work-{n}"
        local.mkdir()
        requested=local/"request.json"
        predecessor=local/"custody-confirmed.json"
        product=b/f"limited-pilot-r{n}.json"
        if n==1:
            self.r.invoke("limited pilot: no submitted confirmation request",
                          [*confirm,"absent",predecessor],a,3)
            check(not predecessor.exists() and not product.exists(),"no request should produce no final receipt")
            store(out/"technical/f03-pilot.json",{"stage":1,"result":"held","cause":self.r.receipts[-1]["result"],
                  "custody":digest(custody),"release":digest(accepted)})
            return
        cash=out/'transactions/cash-timing.json'
        token=out/'nodes/svc-cash-timing/unit/signer.pem'
        check(digest(token)==combined['cash-timing'],'unregistered cash issuer')
        shutil.copyfile(token,a/'cash-time.pem')
        claim={"cashSha":digest(cash),"day":"12-07","effectiveAt":"14:24:30","authorizedMinor":100000000,
               "stage":n,"environment":"prod","order":401,"scope":"limited-pilot-final-receipt",
               "custodySha":digest(custody),"maxUnits":1200,"verifyThrough":2034}
        identity.signed_input(self.registrar,claim,requested)
        signed=json.loads(self.r.invoke("custody officer confirms scoped limited pilot",[*confirm,requested,predecessor,cash],a))
        check(signed["outputSha"]==digest(predecessor),"confirmation lost")
        observed=json.loads(self.r.invoke("issue and retain limited receipt after actual DvP release",[*publish,predecessor,product],b))
        check(observed["outputSha"]==digest(product),"final copy differs")
        scoped_a=out/"nodes/n611/pilot-custody"
        scoped_b=out/"nodes/n418/pilot-final"
        for folder,paths in [(scoped_a,[requested,predecessor,a/"cash-time.pem",a/"custody.pem",a/"pilot-authority.pem"]),
                             (scoped_b,[product,b/"settlement.pem",b/"trial-issuer.pem",b/"pilot-confirmation.pem"])]:
            folder.mkdir(parents=True)
            for src in paths:shutil.copyfile(src,folder/src.name)
        volume=read(out/"volumes.json")
        for node,folder in [("n611",scoped_a),("n418",scoped_b)]:
            volume["selected"].setdefault(node,[]).append(folder.name)
            volume["retained"].setdefault(node,{})[folder.name]=files(folder)
        store(out/"volumes.json",volume)
        store(out/"technical/f03-pilot.json",{"stage":2,"result":observed["status"],
             "custody":digest(custody),"release":digest(accepted),"confirmation":signed,"receipt":observed,
             "scope":"Order 401 only; future evidence retention intent, verified at run time",
             "n611":files(scoped_a),"n418":files(scoped_b)})
