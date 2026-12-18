"""F03 role n931 emits signed submission decisions for n365 to consume."""
import base64
import json
import shutil
import sys
from pathlib import Path
from fleet import check, digest, files, read, store


class Mandate:
    def __init__(self,recovery):
        self.r=recovery
        self.host=recovery.pool.host("n931")
        self.path=recovery.root/"repos/n931/apps/mandate-gate"
        self.path.mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parent/"mandate.py",self.path/"mandate.py")
        self.operator=recovery.key_home/"submitter.key"
        self.emit=self.host.work/"decisions.key"
        self.public=self.host.work/"decisions.pem"

    def stage(self,n,out):
        identity=self.r.identity
        work=self.host.work/f"round-{n}"
        work.mkdir()
        if n==1:
            identity.issue_key(self.operator,self.host.work/"submitter.pem")
            identity.issue_key(self.emit,self.public)
            shutil.copyfile(self.public,identity.reconcile.work/"mandate.pem")
        cargo=out/"transactions/custody-desk.json"
        custody_key=out/"nodes/svc-custody-desk/unit/signer.pem"
        check(digest(custody_key)==read(self.r.root/"role-identities.json")["signers"]["custody-desk"],"custody-signer drift")
        raw=read(cargo)
        batch=json.loads(base64.b64decode(raw["payload"],validate=True))
        instructions=[]
        args=[sys.executable,"-I","-B",self.path/"mandate.py",str(n),cargo,custody_key]
        member=self.host.work/"submitter.pem"
        for row in batch["result"]["rows"]:
            request={key:row[key] for key in ("order","environment","day","currency","account","units","amount")}
            request.update(stage=n,custody_sha=digest(cargo),purpose="settlement-submission")
            original=work/f"submitted-{row['order']}.json"
            identity.signed_input(self.operator,request,original)
            output=self.r.invoke("verify custody-bound submission mandate",[*args,original,member,self.r.ssl],work)
            instructions.append(json.loads(output))
        check(len({(r["order"], r["environment"]) for r in instructions})==len(instructions),"repeated submission mandate")
        document=work/"decisions.json"
        identity.signed_input(self.emit,{"stage":n,"role":"mandate-gate","custody_sha":digest(cargo),
                                       "eligible":instructions},document)
        selected=out/"nodes/n931/mandate-gate"
        shutil.copytree(work,selected,ignore=shutil.ignore_patterns("*.payload","*.sig"))
        shutil.copyfile(member,selected/"submitter.pem")
        shutil.copyfile(self.public,selected/"decisions.pem")
        volume=read(out/"volumes.json")
        volume["selected"].setdefault("n931",[]).append("mandate-gate")
        volume["retained"].setdefault("n931",{})["mandate-gate"]=files(selected)
        store(out/"volumes.json",volume)
        store(out/"technical/f03-mandate.json",{"stage":n,"len":len(instructions),"custody":digest(cargo),
              "decisions":digest(document),"role_scope":"permission to submit for matching custody instruction and environment",
              "evidence":files(selected)})
        return document
