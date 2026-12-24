"""Synthetic F03 archive and recovery role integration. Only the F03 lab calls this."""
import csv
import json
import shutil
import subprocess as sp
import sys
from pathlib import Path
from uuid import uuid4

from fleet import check, clean, digest, files, read, store


class Recovery:
    def __init__(self,pool,root,bank):
        self.pool=pool
        self.pool_root=pool.root
        self.root=root
        self.key_home=pool.root/"recovery-session"
        self.key_home.mkdir()
        self.archive=pool.host("n382")
        self.recovery=pool.host("n304")
        self.archive_app=root/"repos/n382/apps/retained-reports"
        self.archive_app.mkdir(parents=True,exist_ok=True)
        source=Path(__file__).resolve().parent
        for name in ("archive.mjs","rehearse.py"):
            check((source/name).is_file(),"role source missing")
        self.src=source
        shutil.copyfile(source/"archive.mjs",self.archive_app/"archive.mjs")
        self.receipts=[]
        self.runid=str(uuid4())
        csv_path=bank/"cmdb-export.csv"
        with csv_path.open(encoding="utf-8-sig",newline="") as stream:
            reader=csv.DictReader(stream)
            columns=reader.fieldnames
            data=list(reader)
        for row in data:
            if row["Name"]=="Legacy Settlement Reports":
                check(row["Hosts"]=="n382","archive registry identity")
                row["Repositories"]="n382:/apps/retained-reports"
            if row["Name"]=="End-of-Day Ledger Recovery":
                check(row["Hosts"]=="n304","recovery registry identity")
            if row["Name"]=="Member Portal Authentication":
                check(row["Hosts"]=="n898","portal registry identity")
                row["Repositories"]="n898:/apps/member-portal"
            if row["Name"]=="Reconciliation Batch Authentication":
                check(row["Hosts"]=="n365","reconciliation registry identity")
                row["Repositories"]="n365:/apps/close-attestation"
            if row["Name"]=="Receipt Quarantine and Redelivery":
                check(row["Hosts"]=="n983","receipt quarantine role identity")
                row["Repositories"]="n983:/apps/receipt-hold"
            if row["Name"]=="Instruction Validation":
                check(row["Hosts"]=="n931","mandate role identity")
                row["Repositories"]="n931:/apps/mandate-gate"
            if row["Name"]=="Acceptance Test Report Packaging":
                check(row["Hosts"]=="n925","acceptance packager registry identity")
                row["Repositories"]="n925:/apps/acceptance-bundle"
            if row["Name"]=="Rehearsal Roster Import":
                check(row["Hosts"]=="n914","exercise roster registry identity")
                row["Repositories"]="n914:/apps/exercise-roster"
            if row["Name"]=="Pilot Securities Confirmation":
                check(row["Hosts"]=="n611","pilot custody registry identity")
                row["Repositories"]="n611:/apps/pilot-custody"
            if row["Name"]=="Pilot Receipt Issuance":
                check(row["Hosts"]=="n418","pilot issuer registry identity")
                row["Repositories"]="n418:/apps/pilot-final-receipt"
        with csv_path.open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=columns)
            writer.writeheader()
            writer.writerows(data)
        self.ssl=pool.tool
        self.node=pool.node
        from f03_recovery.native_identity import F03Identity
        self.identity=F03Identity(self)
        from f03_recovery.native_receipt_hold import ReceiptHold
        self.hold=ReceiptHold(self)
        from f03_recovery.redelivery import Redelivery
        self.delivery=Redelivery(self)
        from f03_recovery.native_mandate import Mandate
        self.mandate=Mandate(self)
        from f03_recovery.native_exercise import Exercise
        self.exercise=Exercise(self)
        from f03_recovery.native_pilot import Pilot
        self.pilot=Pilot(self)

    def invoke(self, label, args, wd, expected=0):
        with sp.Popen(args,cwd=wd,env=clean(wd),stdout=sp.PIPE,stderr=sp.PIPE) as proc:
            try:
                data,err=proc.communicate(timeout=20)
            except sp.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
        check(proc.returncode==expected,f"{label}: {err.decode(errors='replace')}")
        activity={"operation":label,"pid":proc.pid,"exit":proc.returncode,
                  "result":err.decode(errors="replace").strip() if expected else "ok"}
        work=Path(wd).resolve()
        location=next((h.name for h in self.pool.hosts.values() if work.is_relative_to(h.work.resolve())),None)
        if location is not None:
            activity["deployed_role"]=location
            for argument in args[1:]:
                current=Path(argument)
                if current.suffix not in {".mjs",".py",".pyz"} or not current.is_absolute():
                    continue
                if current.is_file() and (current.resolve().is_relative_to(self.root.resolve()) or
                                          current.resolve().is_relative_to(self.pool_root.resolve())):
                    activity["executed_entry"]={"file":current.name,"sha256":digest(current)}
                    break
        self.receipts.append(activity)
        return data

    def init_sources(self, key):
        tmp=self.key_home/"package"
        tmp.mkdir()
        self.identity.begin(key,tmp)
        shutil.copyfile(key,tmp/"settlement-signer.pem")
        shutil.copyfile(key,self.archive_app/"settlement-signer.pem")
        shutil.copyfile(self.src/"rehearse.py",tmp/"__main__.py")
        (self.recovery.work/"installed").mkdir()
        self.image=self.recovery.work/"installed/rehearsal.pyz"
        self.invoke("package build",[sys.executable,"-I","-B","-m","zipapp",tmp,"-c","-o",self.image],self.key_home)
        self.restore_db=self.recovery.work/"rehearsal.sqlite"
        self.report_index=self.archive.work/"retained"
        self.report_index.mkdir()

    def stage(self,n,out):
        self.receipts.clear()
        signer=out/"nodes/svc-dvp-book/unit/signer.pem"
        check(digest(signer)==read(self.root/"role-identities.json")["signers"]["dvp-book"],"settlement signer differs")
        if n==1:self.init_sources(signer)
        check(digest(signer)==digest(self.archive_app/"settlement-signer.pem"),"settlement key rotated without re-enrolment")
        report=out/"transactions/dvp-book.json"
        def archive(label,verb,value):
            return self.invoke(label,[self.node,"--disable-warning=ExperimentalWarning",
                 self.archive_app/"archive.mjs",verb,self.report_index,str(value)],self.archive.work)
        def restore(label,packet,permit):
            return self.invoke(label,[sys.executable,"-I","-B",self.image,packet,permit,self.restore_db,self.ssl],
                               self.recovery.work)
        kept=json.loads(archive("retain DvP result","retain",report))
        check(kept["stage"]==n and kept["digest"]==digest(report),"retained bytes")
        self.identity.member_query(n,report,archive,out)
        received=archive("internal lookup archived report for rehearsal","retrieve",n)
        check(received==report.read_bytes(),"archive response drift")
        received_path=self.recovery.work/f"retained-{n}.json"
        received_path.write_bytes(received)
        trial=self.recovery.work/f"rehearsal-{n}.json"
        mandate=self.mandate.stage(n,out)
        self.identity.issue_rehearsal_grant(n,received_path,out/"exchange/result.json",trial,mandate)
        recovered=json.loads(restore("restore signed archive to rehearsal",received_path,trial))
        repeated=json.loads(restore("repeat rehearsal restore",received_path,trial))
        check(recovered["status"]=="restored" and repeated["status"]=="unchanged","rehearsal status")
        if n==2:
            previous=self.recovery.work/"retained-1.json"
            historical=archive("lookup prior original after rotation","retrieve",1)
            check(previous.read_bytes()==historical,"prior archive overwritten")
        evidence=[]
        for host, name, source in [(self.archive,"retained-report",self.report_index/"catalog.sqlite"),
                    (self.recovery,"rehearsal",self.restore_db),(self.recovery,"rehearsal",received_path),
                    (self.recovery,"rehearsal",trial)]:
            target=out/"nodes"/host.name/name/source.name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(source,target)
            evidence.append(target.relative_to(out).as_posix())
        install=out/"software/n304/archive-recovery/rehearsal.pyz"
        install.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(self.image,install)
        volume=read(out/"volumes.json")
        for host,name in [("n382","retained-report"),("n304","rehearsal")]:
            volume["selected"].setdefault(host,[]).append(name)
            volume["retained"].setdefault(host,{})[name]=files(out/"nodes"/host/name)
        store(out/"volumes.json",volume)
        scan=read(out/"technical/readback.json")
        scan["samples"]=files(out/"software")
        scan["selected"]=files(out/"nodes")
        store(out/"technical/readback.json",scan)
        self.hold.stage(n,out)
        target=self.delivery.stage(n,out)
        self.exercise.stage(n,out,mandate)
        self.pilot.stage(n,out)
        store(out/"technical/f03-recovery.json",{"run_id":self.runid,"stage":n,
              "input_sha256":digest(report),"deployed_source":digest(self.archive_app/"archive.mjs"),
              "installed_package":digest(install),"scope":"files, local synthetic process use, rehearsal only",
              "evidence":{path:digest(out/path) for path in evidence},
              "recovered":recovered,"repeat":repeated["status"],"processes":self.receipts})
        return self.identity.snapshot(n,out)+[target]

