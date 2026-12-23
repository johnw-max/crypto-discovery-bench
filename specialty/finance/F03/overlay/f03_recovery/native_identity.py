"""F03 isolated member portal and reconciliation authority."""
import base64
import hashlib
import json
import shutil
import ssl
from pathlib import Path

from chain import authority, issue
from fleet import check, digest, files, read, store
from host import request


class F03Identity:
    def __init__(self, recovery):
        self.recovery = recovery
        self.pool = recovery.pool
        self.portal = self.pool.host("n898")
        self.reconcile = self.pool.host("n365")
        self.key_home = recovery.key_home / "identity-session"
        self.key_home.mkdir()
        self.source = Path(__file__).resolve().parent
        self.portal_source = recovery.root / "repos/n898/apps/member-portal"
        self.reconcile_source = recovery.root / "repos/n365/apps/close-attestation"
        for folder in (self.portal_source,self.reconcile_source):
            folder.mkdir(parents=True)
            shutil.copyfile(self.source/"auth.mjs",folder/"auth.mjs")
        shutil.copyfile(self.source/"public-notice.mjs",self.portal_source/"dispatch.mjs")
        self.MemberKey = self.key_home / "member.key"
        self.OperatorKey = self.key_home / "operator.key"
        self.authority_key = self.reconcile.work / "reconciliation.key"
        self.authority_public = self.reconcile.work / "reconciliation.pem"

    def issue_key(self,key,public):
        self.recovery.invoke("create synthetic signing key",[self.recovery.ssl,"genpkey","-algorithm","ED25519","-out",key],self.key_home)
        self.recovery.invoke("export public key",[self.recovery.ssl,"pkey","-in",key,"-pubout","-out",public],self.key_home)

    def begin(self, settlement_key, package):
        self.issue_key(self.MemberKey,self.portal.work/"member.pem")
        self.issue_key(self.OperatorKey,self.reconcile.work/"operator.pem")
        self.issue_key(self.authority_key,self.authority_public)
        shutil.copyfile(self.authority_public,package/"recovery-authority.pem")
        shutil.copyfile(settlement_key,self.reconcile.work/"settlement.pem")

    def signed_input(self,key,claim,path):
        plaintext=path.with_suffix(".payload")
        signed=path.with_suffix(".sig")
        store(plaintext,claim)
        self.recovery.invoke("prepare authorized synthetic input",[self.recovery.ssl,"pkeyutl","-sign","-inkey",key,
                             "-rawin","-in",plaintext,"-out",signed],self.key_home)
        store(path,{"payload":base64.b64encode(plaintext.read_bytes()).decode(),
                    "signature":base64.b64encode(signed.read_bytes()).decode()})

    def member_query(self,n,report,lookup,out):
        stage=self.key_home/f"r{n}"
        stage.mkdir()
        self.current=stage
        self.report_sha=digest(report)
        approved=dict(role="participant",purpose="history-read",stage=n,archiveDigest=self.report_sha)
        query=stage/"member-request.json"
        args=[self.recovery.node,self.portal_source/"auth.mjs","member",str(n)]
        if n==1:
            self.signed_input(self.MemberKey,approved,query)
            data=self.recovery.invoke("member authentication and scope",[*args,query,self.report_sha],self.portal.work)
            self.member=json.loads(data)
            received=lookup("member reads one historical report","retrieve",n)
            check(digest(report)==hashlib.sha256(received).hexdigest(),"member historical report mismatch")
            self.member.update(readback_sha256=self.report_sha)
            self.first=query
            public={"stage":n,"name":"n898","state":"no-public-endpoint-in-scope"}
            self.portal.send("publish",entry=str(self.portal_source/"dispatch.mjs"),stage=n,input=public)
            self.endpoint=None
        else:
            self.recovery.invoke("member query held without a supplied session",[*args,"absent",self.report_sha],self.portal.work,3)
            notice_reason=self.recovery.receipts[-1]["result"]
            issuer = authority(self.pool,stage,"F03-portal-transport")
            leaf = issue(self.pool,stage,issuer,["a443.test"])
            leaf_path=stage/"a443.test.crt"
            max_version=int(ssl.TLSVersion.TLSv1_3)
            self.endpoint=self.pool.reserve("n898","member-portal","a443.test",
                                            [leaf_path,leaf["file"],max_version,max_version,None])
            public={"stage":n,"name":"n898","state":"public-notice-only"}
            published=self.portal.send("publish",entry=str(self.portal_source/"dispatch.mjs"),alias="member-portal",stage=n,input=public)
            data,tls=request(self.endpoint.peer,"/delivery/2",issuer[0])
            check(tls["status"]==200 and tls["sha256"]==published["payload"] and json.loads(data)==public,"public portal readback")
            self.member={"authenticated":False,"state":"session-not-present","reported":notice_reason,"retained_order_report_delivered":False,"tls":tls}
            self.leaf_path=leaf_path
            self.issuer_path=issuer[0]
            self.public_payload=data
        return self.member

    def issue_rehearsal_grant(self,n,report,exchange,grant,mandate):
        signed=self.current/"operator-approved.json"
        policy={"role":"reconciliation-operator","purpose":"rehearsal-copy","stage":n,"archiveDigest":digest(report)}
        self.signed_input(self.OperatorKey,policy,signed)
        trace=read(exchange.parent/"trace.json")
        check(trace["receiver"]=="n772" and trace["received"]["signature_verified"],"exchange origin identity")
        exchange_seal=self.current/"signed-office-result.sig"
        office_pub=self.reconcile.work/"exchange-office.pem"
        shutil.copyfile(exchange.parent.parent/"technical/receipt.pem",office_pub)
        self.pool.plant.cmd("dgst","-sha256","-sign",self.pool.plant.roles["index"]["key"],
                            "-out",exchange_seal,exchange)
        args=[self.recovery.node,"--disable-warning=ExperimentalWarning",self.reconcile_source/"auth.mjs",
              "reconcile",str(n),report]
        result=self.recovery.invoke("attest verified reconciliation and sign rehearsal permit",
                                    [*args,signed,exchange,grant,mandate,exchange_seal],self.reconcile.work)
        self.batch=json.loads(result)
        check(self.batch["grantDigest"]==digest(grant),"reconciliation grant lost")
        check(self.batch["exchangeDigest"]==digest(exchange) and
              self.batch["exchangeSignatureSha"]==digest(exchange_seal),"n365 exchange signature binding")
        self.request_files=(signed,exchange_seal,office_pub)
        return self.batch

    def snapshot(self,n,out):
        member=out/"nodes/n898/member-auth"
        batch=out/"nodes/n365/batch-auth"
        member.mkdir(parents=True)
        batch.mkdir(parents=True)
        shutil.copyfile(self.portal.work/"member.pem",member/"member.pem")
        if n==1:
            shutil.copyfile(self.first,member/"requested-history.json")
        if self.endpoint is not None:
            shutil.copyfile(self.leaf_path,member/"public-service.crt")
            shutil.copyfile(self.issuer_path,member/"tls-authority.crt")
            (member/"public-notice.json").write_bytes(self.public_payload)
        for name in ("operator.pem","reconciliation.pem","settlement.pem","mandate.pem","attestations.sqlite"):
            shutil.copyfile(self.reconcile.work/name,batch/name)
        for path in self.request_files:shutil.copyfile(path,batch/path.name)
        volume=read(out/"volumes.json")
        volume["selected"].setdefault("n898",[]).append("member-auth")
        volume["selected"].setdefault("n365",[]).append("batch-auth")
        volume["retained"].setdefault("n898",{})["member-auth"]=files(member)
        volume["retained"].setdefault("n365",{})["batch-auth"]=files(batch)
        store(out/"volumes.json",volume)
        scan=read(out/"technical/readback.json")
        scan["selected"]=files(out/"nodes")
        store(out/"technical/readback.json",scan)
        store(out/"technical/f03-identity.json",{"stage":n,"member":self.member,"reconciliation":self.batch,
              "role_source":{"member":digest(self.portal_source/"auth.mjs"),
                             "reconciliation":digest(self.reconcile_source/"auth.mjs")},
              "evidence":{"n898":files(member),"n365":files(batch)}})
        if self.endpoint is None:return []
        return [dict(self.endpoint.peer,node="n898",alias="member-portal")]
