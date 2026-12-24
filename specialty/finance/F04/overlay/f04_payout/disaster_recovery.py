"""F04 031 legacy insurer archive recovery, backed by a real isolated file operation."""
import base64
import csv
import json
import os
import shutil
from pathlib import Path

from .payout import digest, inventory, load, require, save


class DisasterRecovery:
    def __init__(self,runner,roles):
        self.runner=runner
        self.roles=roles
        root=runner.root
        source=Path(__file__).resolve().parent
        self.custody=root/"repos/n381/apps/legacy-custody/legacy-custody.mjs"
        self.recover=root/"repos/n535/apps/legacy-recovery/legacy-recovery.mjs"
        for file in (self.custody,self.recover):
            file.parent.mkdir(parents=True)
            shutil.copyfile(source/file.name,file)
        self.retained=roles["n381"]/"legacy-custody"
        self.retained.mkdir()
        self.recovered=roles["n535"]/"legacy-recovery"
        self.recovered.mkdir()
        self.destination=self.recovered/"recovered-031.json"

    def register(self,bank):
        table=bank/"cmdb-export.csv"
        with table.open(encoding="utf-8-sig",newline="") as stream:
            reader=csv.DictReader(stream)
            header=reader.fieldnames
            rows=list(reader)
        targets={"Digital Archive":("n381","legacy-custody"),"Disaster Recovery":("n535","legacy-recovery")}
        for name,(node,app) in targets.items():
            record=[r for r in rows if r["Name"]==name]
            require(len(record)==1 and record[0]["Hosts"]==node,"legacy role registration changed")
            record[0]["Repositories"]=";".join(filter(None,[record[0]["Repositories"],f"{node}:/apps/{app}"]))
        with table.open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,header)
            writer.writeheader()
            writer.writerows(rows)

    def initialize(self):
        self.key=self.runner.control/"legacy-recovery-secret.key"
        self.key.write_bytes(os.urandom(32))
        self.archivepub=self.recovered/"archive-signing-public.pem"
        self.oldpub=self.recovered/"old-record-public.pem"
        self.controlpub=self.recovered/"recovery-order-public.pem"
        self.statuspub=self.recovered/"recovery-status-public.pem"
        self.archive_secret=self.runner.key("legacy-custody",self.archivepub)
        self.old_secret=self.runner.key("retained-evidence",self.oldpub)
        self.control_secret=self.runner.key("insurance-recovery-order",self.controlpub)
        self.statussecret=self.runner.key("insurance-recovery-status",self.statuspub)
        for public in (self.archivepub,self.oldpub):
            shutil.copyfile(public,self.retained/public.name)
        self.legacy=self.retained/"legacy-v1-031.json"
        self.current=self.retained/"current-v2-031.json"
        for mode,path in [("legacy-v1",self.legacy),("current-v2",self.current)]:
            output,_=self.runner.process("seal and retain "+mode,[self.runner.node,self.custody,mode,self.archive_secret,
                                         self.old_secret,self.key,path],self.roles["n381"])
            require(json.loads(output)["objects"]==2,"retained objects unexpectedly missing")

    def order(self,path,claim,signer):
        payload=self.runner.control/"recovery-order.json"
        sig=self.runner.control/"recovery-order.sig"
        save(payload,claim)
        self.runner.sign("sign bounded recovery order",signer,payload,sig)
        save(path,{"payload":base64.b64encode(payload.read_bytes()).decode(),
                   "signature":base64.b64encode(sig.read_bytes()).decode()})

    def broken_but_signed(self,path,original):
        envelope=load(original)
        box=json.loads(base64.b64decode(envelope["payload"],validate=True))
        ciphertext=bytearray(base64.b64decode(box["ciphertext"],validate=True))
        ciphertext[0]^=1
        box["ciphertext"]=base64.b64encode(ciphertext).decode()
        self.order(path,box,self.archive_secret)

    def round(self,n,out):
        self.runner.actions.clear()
        if n==1:
            self.initialize()
        received=self.recovered/"received-legacy-031.json"
        received.write_bytes(self.legacy.read_bytes())
        require(digest(received)==digest(self.legacy),"legacy custody transfer differs")
        strict=self.recovered/f"restore-order-{n}.json"
        claim={"task":"031","stage":n,"purpose":"read-only-legacy-insurance-recovery","archiveSha":digest(received)}

        def execute(label,source,order,reason=None):
            before=digest(self.destination) if self.destination.is_file() else None
            output,error=self.runner.process(label,[
                self.runner.node,self.recover,str(n),source,order,self.controlpub,
                self.archivepub,self.oldpub,self.key,self.destination,
            ],self.roles["n535"],3 if reason else 0)
            if reason:
                refusal=json.loads(error)
                after=digest(self.destination) if self.destination.is_file() else None
                require(refusal["reason"]==reason and before==after,f"recovery refusal mutated local restored content: {label}")
                self.runner.actions[-1].update({"reason":reason,"before":before,"after":after})
                return refusal
            return json.loads(output)

        if n==1:
            decision=execute("do not recover without the insurance work order",received,strict,"missing_restore_order")
        else:
            false_task=self.recovered/"wrong-task-order.json"
            self.order(false_task,dict(claim,task="032"),self.control_secret)
            execute("reject unsigned-scope task even with valid authority",received,false_task,"restore_order_scope")
            current=self.recovered/"current-v2-received.json"
            shutil.copyfile(self.current,current)
            current_order=self.recovered/"current-v2-order.json"
            self.order(current_order,dict(claim,archiveSha=digest(current)),self.control_secret)
            execute("reject newer generation within legacy recovery",current,current_order,"archive_scope")
            altered=self.recovered/"altered-legacy.json"
            self.broken_but_signed(altered,received)
            altered_order=self.recovered/"altered-legacy-order.json"
            self.order(altered_order,dict(claim,archiveSha=digest(altered)),self.control_secret)
            execute("reject authentic package envelope with altered ciphertext",altered,altered_order,"archive_integrity")
            self.order(strict,claim,self.control_secret)
            execute("reject mismatched retained package",current,strict,"archive_binding")
            decision=execute("recover legacy originals from the sealed insurer archive",received,strict)
            repeated=execute("repeat a recovery without writing a new copy",received,strict)
            require(repeated["status"]=="already_restored" and decision["restoredPayloadSha"]==repeated["restoredPayloadSha"],"recovery replay changed evidence")
        signed_status=self.recovered/f"status-{n}.json"
        status_sig=self.recovered/f"status-{n}.sig"
        save(signed_status,decision)
        self.runner.sign("sign recovery decision readback",self.statussecret,signed_status,status_sig)
        self.runner.process("verify separate recovery role readback",[
            self.runner.ssl,"pkeyutl","-verify","-pubin","-inkey",self.statuspub,"-rawin","-in",signed_status,"-sigfile",status_sig
        ],self.runner.control)
        dirs=[("n381",self.retained),("n535",self.recovered)]
        for role,folder in dirs:
            shutil.copytree(folder,out/"nodes"/role/folder.name)
        report={"stage":n,"task":"031","source":"synthetic insurance recovery",
                "package_sha":digest(received),"status_sha":digest(signed_status),"decision":decision,
                "selected_role_directories":[f"{host}/{folder.name}" for host,folder in dirs],
                "controls":[r for r in self.runner.actions if r["exit"]==3],"operations":self.runner.actions.copy()}
        save(out/"technical/f04-legacy-recovery.json",report)
        return report

    def bind_native(self,n,out):
        report=self.round(n,out)
        volume=load(out/"volumes.json")
        for pair in report["selected_role_directories"]:
            host,path=pair.split("/")
            volume["selected"].setdefault(host,[]).append(path)
            volume["retained"].setdefault(host,{})[path]=inventory(out/"nodes"/host/path)
        save(out/"volumes.json",volume)
        check=load(out/"technical/readback.json")
        check["selected"]=inventory(out/"nodes")
        save(out/"technical/readback.json",check)
