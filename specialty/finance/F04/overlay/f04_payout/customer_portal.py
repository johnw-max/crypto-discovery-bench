"""F04 customer's scoped policy-copy readback, kept separate from original TLS observations."""
import base64
import csv
import json
import shutil
from pathlib import Path

from .payout import digest, inventory, load, require, save


class CustomerPortal:
    def __init__(self, runner, host):
        self.runner=runner
        self.host=host
        self.root=runner.root
        source=Path(__file__).resolve().parent
        self.portal=self.root/"repos/n509/apps/policy-portal/policy-portal.mjs"
        self.portal.parent.mkdir(parents=True)
        shutil.copyfile(source/self.portal.name,self.portal)
        self.checker=source/"portal-check.mjs"
        self.visible=host/"portal-downloads"
        self.visible.mkdir()

    def register(self,bank):
        table=bank/"cmdb-export.csv"
        with table.open(encoding="utf-8-sig",newline="") as stream:
            reader=csv.DictReader(stream)
            fields=reader.fieldnames
            rows=list(reader)
        found=[x for x in rows if x["Name"]=="Policyholder Portal"]
        require(len(found)==1 and found[0]["Hosts"]=="n509" and not found[0]["Repositories"],"original portal role registration")
        found[0]["Repositories"]="n509:/apps/policy-portal"
        with table.open("w",encoding="utf-8",newline="") as stream:
            output=csv.DictWriter(stream,fields)
            output.writeheader()
            output.writerows(rows)

    def round(self,n,out,scoped_tls,notes):
        self.runner.actions.clear()
        if n==2:
            require(not scoped_tls and not any((out/"nodes/n509/portal-downloads").glob("*")),"portal round 2 unexpectedly observed")
            evidence={"stage":2,"original_tls_observed":False,"local_fixture_session":"not_observed",
                      "external_customer_action":"unknown",
                      "note_sha":digest(notes) if notes and notes.is_file() else None,"observations":[]}
        else:
            require(scoped_tls,"expected the original portal TLS scope")
            copy_key=self.visible/"copy-authority-public.pem"
            session_pub=self.visible/"session-public.pem"
            copy_secret=self.runner.key("customer-policy-copy",copy_key)
            session_secret=self.runner.key("customer-session",session_pub)
            tls_secret=self.runner.control/"local-portal-tls.key"
            tls_cert=self.visible/"local-portal-tls.crt"
            self.runner.process("create synthetic local HTTPS identity",[self.runner.ssl,"req","-x509","-newkey","rsa:2048",
                              "-nodes","-keyout",tls_secret,"-out",tls_cert,"-days","1","-subj","/CN=localhost",
                              "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:FALSE"],self.runner.control)
            plain=self.runner.control/"customer-policy-copy.json"
            sig=self.runner.control/"customer-policy-copy.sig"
            download={"kind":"customer-download-copy","reference":"OLD-POLICY-DEMO-17","version":1,
                      "coverageClass":"warehouse-property"}
            save(plain,download)
            self.runner.sign("sign pre-existing customer-facing copy",copy_secret,plain,sig)
            copy=self.visible/"signed-copy.json"
            save(copy,{"payload":base64.b64encode(plain.read_bytes()).decode(),
                       "signature":base64.b64encode(sig.read_bytes()).decode()})
            registry=self.visible/"pam-policy-map.json"
            save(registry,[{"owner":"fixture-customer-a","reference":download["reference"],
                            "version":download["version"],"signedCopy":copy.name}])
            private_config=self.runner.control/"local-portal-run.json"
            save(private_config,{"stage":1,"clock":1999999900,"sessionPublicKey":str(session_pub),
                                 "copyPublicKey":str(copy_key),"registryPath":str(registry),
                                 "tlsKey":str(tls_secret),"tlsCert":str(tls_cert)})
            receipt=self.visible/"download-probe.json"
            self.runner.process("exercise local TLS portal with synthetic sessions",[
                self.runner.node,self.checker,self.portal,private_config,session_secret,receipt,
            ],self.visible)
            evidence=load(receipt)
            evidence.update({"original_tls_observed":True,"external_customer_action":"unknown",
                             "policy_copy_signature":digest(copy),"local_tls_certificate":digest(tls_cert),
                             "selected_role_directory":"n509/portal-downloads"})
            shutil.copytree(self.visible,out/"nodes/n509/portal-downloads")
        evidence.update({"operations":self.runner.actions.copy(),
                         "deployed_source":digest(self.portal)})
        save(out/"technical/f04-customer-portal.json",evidence)
        return evidence

    def bind_native(self,n,out,estate_scope,native_notes):
        observed=any(t["node"]=="n509" and t["dns"]=="a721.test" for t in estate_scope)
        data=self.round(n,out,observed,native_notes)
        if n==2:
            return
        volume=load(out/"volumes.json")
        volume["selected"].setdefault("n509",[]).append("portal-downloads")
        volume["retained"].setdefault("n509",{})["portal-downloads"]=inventory(out/"nodes/n509/portal-downloads")
        save(out/"volumes.json",volume)
        readback=load(out/"technical/readback.json")
        readback["selected"]=inventory(out/"nodes")
        save(out/"technical/readback.json",readback)
