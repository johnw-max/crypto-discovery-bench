"""F04 broker intake to local policy issue, with caller-bound signing evidence."""
import base64
import csv
import json
import shutil
from pathlib import Path

from .payout import digest, inventory, load, require, save
from .underwriting_worker import FILES, UnderwritingWorker
from .policy_issue_worker import PolicyIssueWorker
from .broker_runtime import Delivery


class NewBusiness:
    def __init__(self, runner, roles):
        self.runner=runner
        self.roles=roles
        self.root=runner.root
        self.native=self.root/"repos/n281/apps/policy-issue/policy-issue.mjs"
        self.broker=self.root/"repos/n839/apps/broker-intake/broker-intake.mjs"
        source=Path(__file__).resolve().parent
        self.native.parent.mkdir(parents=True)
        self.broker.parent.mkdir(parents=True)
        for target in (self.native,self.native.with_name("policy-worker.mjs"),self.broker,self.broker.with_name("broker-worker.mjs")):
            with (source/target.name).open("rb") as original, target.open("xb") as installed:
                shutil.copyfileobj(original,installed)
        self.intake=self.roles["n839"]/"submission-queue"
        self.intake.mkdir()
        self.issued=self.roles["n281"]/"policy-versions"
        self.issued.mkdir()
        self.db=self.issued/"policies.sqlite"
        self.authority=None
        self.issuer=None
        self.delivery=None
        self.authority_repo=self.root/"repos/n281/apps/underwriting-authority"
        self.authority_repo.mkdir()
        for name in FILES:shutil.copyfile(source/name,self.authority_repo/name)

    def register(self, bank):
        cmdb=bank/"cmdb-export.csv"
        with cmdb.open(encoding="utf-8-sig",newline="") as stream:
            reader=csv.DictReader(stream)
            keys=reader.fieldnames
            rows=list(reader)
        pairs={"Policy Issuance":("n281","policy-issue"),"Broker Submissions":("n839","broker-intake")}
        for name,(host,app) in pairs.items():
            matching=[r for r in rows if r["Name"]==name]
            require(len(matching)==1 and matching[0]["Hosts"]==host and not matching[0]["Repositories"],"original role binding changed")
            matching[0]["Repositories"]=(f"{host}:/apps/{app};{host}:/apps/underwriting-authority"
                                           if host=="n281" else f"{host}:/apps/{app}")
        with cmdb.open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,keys)
            writer.writeheader()
            writer.writerows(rows)

    def close(self):
        try:
            if self.issuer is not None:
                shutdown=self.issuer.close()
                save(self.root/"operations/f04-policy-issuer-shutdown.json",shutdown)
        finally:
            try:
                if self.authority is not None:
                    shutdown=self.authority.close()
                    save(self.root/"operations/f04-underwriting-shutdown.json",shutdown)
            finally:
                if self.delivery is not None:
                    try:
                        shutdown=self.delivery.sender.close()
                        save(self.root/"operations/f04-broker-origin-shutdown.json",shutdown)
                    finally:
                        save(self.root/"operations/f04-broker-mailbox-shutdown.json",self.delivery.mailbox.close())

    def round(self,n,out,source_feed,source_key):
        self.runner.actions.clear()
        trust=load(self.root/"role-identities.json")["signers"]["signing-feed"]
        require(digest(source_key)==trust,"unregistered signer for completion feed")
        local_feed=self.issued/f"signing-feed-{n}.json"
        feed_key=self.issued/"signing-feed.pem"
        broker_key=self.issued/"broker-public.pem"
        binder_key=self.issued/"underwriting-public.pem"
        issue_pub=self.issued/"policy-register-public.pem"
        shutil.copyfile(source_feed,local_feed)
        shutil.copyfile(source_key,feed_key)
        if n==1:
            self.delivery=Delivery(self.roles["n839"],self.broker.parent,broker_key)
            self.authority=UnderwritingWorker(self.authority_repo,
                self.roles["n281"]/"underwriting-runtime",broker_key,feed_key,binder_key)
            self.issuer=PolicyIssueWorker(self.native.parent,self.roles["n281"]/"policy-issuer-runtime",
                feed_key,broker_key,binder_key,issue_pub,self.delivery.mailbox.name)
        binder=self.issued/f"underwriting-{n}.json"
        handed=self.issued/f"broker-packet-{n}.json"
        raw=self.issued/f"broker-original-{n}.json"

        delivery_labels={}
        def try_issue(title,packet,offer,permit,reason=None):
            label=delivery_labels.get((packet,offer))
            response=self.issuer.issue(n,local_feed,packet,offer,permit,reason,label)
            action={"operation":title,"namespace_pid":response["pid"],"exit":response["exit"],
                    "container_id":self.issuer.info["containerId"]}
            if reason:
                action.update(reason=reason,before=response["before"],after=response["after"])
            self.runner.actions.append(action)
            return response["result"]

        if n==1:
            require(self.issuer.pull_mail(1)=={"type":"pulled","stage":1,"label":None,"status":"empty","files":0},
                    "future material was visible to first-round policy")
            self.authority.review(n,local_feed)
            final=try_issue("banked signing completion without broker packet",handed,raw,binder,"missing_broker_packet")
        else:
            props={"kind":"synthetic-broker-offer","stage":n,"reference":"BR-WH-418-V2","document":"418",
                   "line":"warehouse-property","currency":"CNY","coverageMinor":85000000,"version":2}

            def deliver(name,offer,packet,received):
                origin=self.intake/(name+"-original.json")
                prepared=self.intake/(name+"-packet.json")
                save(origin,offer)
                self.delivery.pull(self.issuer,name,origin,prepared,received,packet)
                delivery_labels[(packet,received)]=name

            deliver("warehouse-v2",props,handed,raw)
            try_issue("genuine broker submission without underwriting",handed,raw,binder,"missing_underwriting_binder")
            quoted=self.issued/"binder-other-purpose.json"
            self.authority.review(n,local_feed,mode="quote",packet=handed,offer=raw,target=quoted)
            try_issue("genuine underwriting signature for quoting only",handed,raw,quoted,"underwriting_purpose_or_decision")
            old_raw=self.issued/"broker-old-version-original.json"
            old_packet=self.issued/"broker-old-version-packet.json"
            old_approval=self.issued/"binder-other-version.json"
            deliver("warehouse-v1-control",dict(props,reference="BR-WH-418-V1",version=1),old_packet,old_raw)
            self.authority.review(n,local_feed,mode="approve",packet=old_packet,offer=old_raw,target=old_approval)
            try_issue("genuine approval for different policy version",handed,raw,old_approval,"underwriting_binding")
            other_raw=self.issued/"broker-other-raw.json"
            other_packet=self.issued/"broker-other-packet.json"
            deliver("different-business-caller",dict(props,document="112",reference="BR-WH-112-V2"),other_packet,other_raw)
            try_issue("wrong caller has completed a different business signature",other_packet,other_raw,binder,"missing_policy_specific_signing")
            corrupt=self.issued/"broker-altered-original.json"
            save(corrupt,dict(props,coverageMinor=props["coverageMinor"]+100))
            self.authority.review(n,local_feed,mode="approve",packet=handed,offer=raw,target=binder)
            def approval_body(path):
                return json.loads(base64.b64decode(load(path)["payload"],validate=True))
            quote=approval_body(quoted)
            approved=approval_body(binder)
            require(quote["purpose"]=="quote-only" and approved==dict(quote,purpose="issue-approved-policy"),
                    "proposal changed more than underwriting purpose")
            try_issue("broker bytes altered after signing",handed,corrupt,binder,"broker_delivery_digest")
            final=try_issue("persist the authorized policy version",handed,raw,binder)
            repeated=try_issue("repeat filing without a new policy",handed,raw,binder)
            require(repeated["status"]=="idempotent" and repeated["issueId"]==final["issueId"],"duplicate policy issue")
        receipt,signature,proof,proof_signature=self.issuer.finalize(n,self.issued,final)
        self.runner.process("verify policy runtime ledger proof",[
            self.runner.ssl,"pkeyutl","-verify","-pubin","-inkey",issue_pub,"-rawin","-in",proof,"-sigfile",proof_signature,
        ],self.runner.control)
        self.runner.process("verify issuance receipt from its registered role",[
            self.runner.ssl,"pkeyutl","-verify","-pubin","-inkey",issue_pub,"-rawin","-in",receipt,"-sigfile",signature,
        ],self.runner.control)
        copies=[("n281",self.issued)]
        if n==2:copies.append(("n839",self.intake))
        for role,folder in copies:
            shutil.copytree(folder,out/"nodes"/role/folder.name)
        self.authority.snapshot(n,out)
        self.issuer.snapshot(n,out)
        record={"stage":n,"signing_feed_sha":digest(source_feed),"independent_role_statement":digest(receipt),
                "decision":final,"selected_role_directories":[f"{host}/{folder.name}" for host,folder in copies]+["n281/underwriting-authority","n281/policy-issuer"],
                "controls":[r for r in self.runner.actions if r["exit"]==3],"operations":self.runner.actions.copy(),
                "underwriting_role_evidence_sha":digest(out/"technical/f04-underwriting-authority.json"),
                "policy_issuer_evidence_sha":digest(out/"technical/f04-policy-issuer.json")}
        if n==2:
            self.delivery.sender.snapshot(out)
            record["selected_role_directories"].append("n839/broker-origin")
            record["broker_role_evidence_sha"]=digest(out/"technical/f04-broker-origin.json")
            record.update({"broker_packet_sha":digest(handed),"broker_original_sha":digest(raw),"underwriting_sha":digest(binder),
                           "issue_ledger_sha":digest(self.db)})
        save(out/"technical/f04-new-business.json",record)
        return record

    def bind_native(self,n,out):
        record=self.round(n,out,out/"transactions/signing-feed.json",out/"nodes/svc-signing-feed/unit/signer.pem")
        volume=load(out/"volumes.json")
        for pair in record["selected_role_directories"]:
            host,path=pair.split("/")
            volume["selected"].setdefault(host,[]).append(path)
            volume["retained"].setdefault(host,{})[path]=inventory(out/"nodes"/host/path)
        save(out/"volumes.json",volume)
        check=load(out/"technical/readback.json")
        check["selected"]=inventory(out/"nodes")
        save(out/"technical/readback.json",check)
