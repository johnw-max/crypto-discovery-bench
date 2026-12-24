"""F04 signing exercise 000, physically isolated from the normal policy ledger."""
import csv
import json
import shutil
from pathlib import Path

from .payout import digest, inventory, load, require, save


class PolicySandbox:
    def __init__(self,runner,host):
        self.runner=runner
        self.host=host
        self.root=runner.root
        self.script=self.root/"repos/n750/apps/policy-regression/sandbox-regression.mjs"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parent/self.script.name,self.script)
        self.visible=host/"test-lane"
        self.visible.mkdir()

    def register(self,bank):
        table=bank/"cmdb-export.csv"
        with table.open(encoding="utf-8-sig",newline="") as stream:
            read=csv.DictReader(stream)
            columns=read.fieldnames
            roles=list(read)
        selected=[r for r in roles if r["Name"]=="Policy Test Sandbox"]
        require(len(selected)==1 and selected[0]["Hosts"]=="n750" and not selected[0]["Repositories"],"sandbox original role changed")
        selected[0]["Repositories"]="n750:/apps/policy-regression"
        with table.open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,columns)
            writer.writeheader()
            writer.writerows(roles)

    def round(self,n,out,issue_script,production_key,production_issue_ledger=None):
        self.runner.actions.clear()
        evidence={"stage":n,"fixture":"000","scope":"synthetic test-lane only"}
        if n==1:
            evidence["status"]="not_scheduled"
            evidence["production_issue_unchanged"]=True
        else:
            original=digest(production_issue_ledger) if production_issue_ledger and production_issue_ledger.is_file() else None
            sandbox_public=self.visible/"sandbox-old-policy-public.pem"
            sandbox_secret=self.runner.key("sandbox-old-policy-signer",sandbox_public)
            require(digest(production_key)!=digest(sandbox_public),"test identity equals policy issue trust")
            shutil.copyfile(production_key,self.visible/"policy-issue-trust-public.pem")
            request=self.visible/"regression-order.json"
            genuine={"purpose":"legacy-policy-regression","audience":"f04-test-sandbox","stage":2,
                     "fixture":"000","profile":"Policy v1","productionRelease":False}
            save(request,genuine)
            improper=self.visible/"wrong-lane-order.json"
            save(improper,dict(genuine,purpose="issue-approved-policy",productionRelease=True))
            no_output=self.visible/"should-not-sign.json"
            raw,error=self.runner.process("refuse non-sandbox signing request",[
                self.runner.node,self.script,"sign",improper,sandbox_secret,no_output],self.host,3)
            denied=json.loads(error)
            require(denied["reason"]=="test_order_purpose" and not no_output.exists(),"wrong lane accidentally signed")
            signed=self.visible/"signed-regression-000.json"
            self.runner.process("sign older-generation synthetic regression",[
                self.runner.node,self.script,"sign",request,sandbox_secret,signed],self.host)
            answer,_=self.runner.process("read test signature with isolated trust",[
                self.runner.node,self.script,"verify",signed,sandbox_public,request],self.host)
            actual=json.loads(answer)
            require(actual["status"]=="sandbox_verified" and actual["productionRelease"] is False,"sandbox scope")
            scratch=self.runner.control/"sandbox-must-not-issue.sqlite"
            never=self.runner.control/"not-an-input"
            negatives=[{"reason":denied["reason"],"no_output":True}]
            for public,want in [(production_key,"feed_signature"),(sandbox_public,"feed_identity_or_stage")]:
                _,error=self.runner.process("actual policy issue program rejects test artifact",[
                     self.runner.node,"--disable-warning=ExperimentalWarning",issue_script,scratch,signed,public,
                     never,sandbox_public,never,never,sandbox_public,"2",
                ],self.host,3)
                decision=json.loads(error)
                require(decision["reason"]==want and not scratch.exists(),"test completed a policy issue")
                negatives.append({"reason":want,"no_output":True})
            after=digest(production_issue_ledger) if production_issue_ledger and production_issue_ledger.is_file() else None
            require(original==after,"sandbox changed the other lane")
            evidence.update({"status":"sandbox_verified","signed_sha":digest(signed),"verification":actual,
                             "production_issue_before":original,"production_issue_after":after,
                             "production_issue_unchanged":True,"refusals":negatives})
            shutil.copytree(self.visible,out/"nodes/n750/test-lane")
        evidence["operations"]=self.runner.actions.copy()
        save(out/"technical/f04-policy-sandbox.json",evidence)
        return evidence

    def bind_native(self,n,out):
        prod_script=self.root/"repos/n281/apps/policy-issue/policy-issue.mjs"
        prod_key=out/"nodes/svc-signing-feed/unit/signer.pem"
        prod_data=out/"nodes/n281/policy-versions/policies.sqlite"
        self.round(n,out,prod_script,prod_key,prod_data)
        if n==2:
            volumes=load(out/"volumes.json")
            volumes["selected"].setdefault("n750",[]).append("test-lane")
            volumes["retained"].setdefault("n750",{})["test-lane"]=inventory(out/"nodes/n750/test-lane")
            save(out/"volumes.json",volumes)
            selected=load(out/"technical/readback.json")
            selected["selected"]=inventory(out/"nodes")
            save(out/"technical/readback.json",selected)
