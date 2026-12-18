"""F03 exercise roster and acceptance packaging, called by the isolated fixture."""
from pathlib import Path
import gzip
import json
import shutil
from fleet import check, digest, files, read, store


class Exercise:
    def __init__(self, recovery):
        self.r=recovery
        self.roster=recovery.pool.host("n914")
        self.pack=recovery.pool.host("n925")
        self.control=recovery.key_home/"exercise-registrar.key"
        self.roster_secret=self.roster.work/"roster.key"
        self.source={}
        for host,unit in [(self.roster,"exercise-roster"),(self.pack,"acceptance-bundle")]:
            folder=recovery.root/"repos"/host.name/"apps"/unit
            folder.mkdir(parents=True)
            dest=folder/"exercise.mjs"
            shutil.copyfile(Path(__file__).resolve().parent/"exercise.mjs",dest)
            self.source[host.name]=dest

    def stage(self,n,out,mandate):
        helper=self.r.identity
        if n==1:
            helper.issue_key(self.control,self.roster.work/"exercise-desk.pem")
            helper.issue_key(self.roster_secret,self.pack.work/"roster.pem")
            shutil.copyfile(self.r.mandate.public,self.roster.work/"mandate-desk.pem")
            shutil.copyfile(out/"nodes/svc-dvp-book/unit/signer.pem",self.pack.work/"settlement.pem")
        work=self.roster.work/f"round-{n}"
        work.mkdir()
        output=self.pack.work/f"round-{n}"
        output.mkdir()
        dossier=work/"signed-roster.json"
        good=work/"exercise-members.json"
        received=out/"transactions/dvp-book.json"
        helper.signed_input(self.control,{"stage":n,"scope":"exercise-only","orders":[402]},good)
        roster=[self.r.node,self.source["n914"],"enroll",str(n)]
        package=[self.r.node,self.source["n925"],"pack",str(n)]
        cataloged=json.loads(self.r.invoke("load signed exercise roster",[*roster,good,mandate,dossier],self.roster.work))
        check(cataloged["stage"]==n and cataloged["rosterDigest"]==digest(dossier),"roster handoff")
        result=output/"exercise-acceptance.json.gz"
        packed=json.loads(self.r.invoke("publish acceptance-only archive",[*package,dossier,received,result],self.pack.work))
        report=json.loads(gzip.decompress(result.read_bytes()))
        check(packed["bundleDigest"]==digest(result) and packed["rosterDigest"]==digest(dossier),"archive lineage")
        selected=out/"nodes/n914/roster"
        built=out/"nodes/n925/bundle"
        selected.mkdir(parents=True)
        built.mkdir(parents=True)
        for name,source in [("signed-roster.json",dossier),("exercise-members.json",good),
                            ("exercise-desk.pem",self.roster.work/"exercise-desk.pem"),("mandate-desk.pem",self.roster.work/"mandate-desk.pem")]:
            shutil.copyfile(source,selected/name)
        for name,source in [("exercise-acceptance.json.gz",result),("roster.pem",self.pack.work/"roster.pem"),
                            ("settlement.pem",self.pack.work/"settlement.pem")]:
            shutil.copyfile(source,built/name)
        vol=read(out/"volumes.json")
        for host,folder,sub in [("n914",selected,"roster"),("n925",built,"bundle")]:
            vol["selected"].setdefault(host,[]).append(sub)
            vol["retained"].setdefault(host,{})[sub]=files(folder)
        store(out/"volumes.json",vol)
        store(out/"technical/f03-exercise.json",{"stage":n,"exercise":report,"output_sha256":digest(result),
                                               "roster_evidence":files(selected),"packed_evidence":files(built)})
