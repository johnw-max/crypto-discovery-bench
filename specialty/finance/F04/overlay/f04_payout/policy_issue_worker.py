"""Native consumer for the isolated F04 policy issue application."""
import base64
import json
from pathlib import Path
import queue
import shutil
import threading

from .payout import digest, inventory, require, save
from .underwriting_carrier import POLICY, NoNetworkRoleCarrier


def encoded(path):
    return base64.b64encode(path.read_bytes()).decode("ascii") if path.is_file() else None


def exclusive(path,value):
    raw=base64.b64decode(value,validate=True)
    with path.open("xb") as stream:stream.write(raw)


class PolicyIssueWorker:
    def __init__(self,repository,workspace,feed,broker,authority,public,mailbox):
        self.app=workspace/"app"
        self.app.mkdir(parents=True)
        self.work=workspace/"work"
        self.work.mkdir()
        for name in ("policy-issue.mjs","policy-worker.mjs"):shutil.copyfile(repository/name,self.app/name)
        for source,name in ((feed,"signing-feed.pem"),(broker,"broker-public.pem"),(authority,"underwriting-public.pem")):
            shutil.copyfile(source,self.app/name)
        self.installed=inventory(self.app)
        self.events=[]
        self.pulls=[]
        self.start_actor(NoNetworkRoleCarrier(self.app,self.work,POLICY,mailbox))
        try:
            result=self._next()
            expect={"uid":POLICY.uid,"gid":POLICY.uid,"interfaces":["lo"],"readOnlyRoot":True,
                    "readOnlyInstall":True,"privateScratch":True}
            require(result["type"]=="ready" and result["role"]=="policy-register" and
                    result["installation"]==self.installed and result["inside"]==expect and
                    result["privateKeyExported"] is False,"unexpected policy role or installation")
            self.info=self.carrier.boundary(True)
            self.inside=expect
            self.namespace_pid=result["namespacePid"]
            require(type(self.namespace_pid) is int and self.namespace_pid>0,"policy process namespace")
            with public.open("xb") as stream:stream.write(result["publicPem"].encode("ascii"))
            self.public_sha=digest(public)
        except BaseException as error:
            self.failed_start(error)
            raise

    def failed_start(self,error):
        try:self.carrier.cleanup()
        except Exception as cleanup:error.add_note("role cleanup: "+str(cleanup))
        if self.child is not None and self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=5)

    def start_actor(self,carrier):
        self.lines=queue.Queue()
        self.carrier=carrier
        self.child=None
        try:
            self.child=self.carrier.start()
            threading.Thread(target=self._read,daemon=True).start()
        except BaseException as error:
            self.failed_start(error)
            raise

    def pull_mail(self,stage,label=None):
        value=self.send({"type":"pull","stage":stage,"label":label})
        require(value["type"]=="pulled" and value["stage"]==stage and value["label"]==label,"policy mailbox response")
        self.pulls.append({key:v for key,v in value.items() if key not in {"offer","packet"}})
        return value

    def _read(self):
        try:
            for line in self.child.stdout:self.lines.put(json.loads(line))
        except Exception as e:self.lines.put(e)
        finally:self.lines.put(None)

    def _next(self):
        row=self.lines.get(timeout=15)
        if isinstance(row,Exception):raise row
        require(row is not None,"policy role exited before replying")
        return row

    def send(self,command):
        self.child.stdin.write(json.dumps(command)+"\n")
        self.child.stdin.flush()
        return self._next()

    def issue(self,stage,feed,packet,offer,binder,reason,delivery=None):
        inputs={"feed":feed,"packet":packet,"offer":offer,"binder":binder}
        sent={key:encoded(path) for key,path in inputs.items()}
        if delivery is not None:
            sent["packet"]=sent["offer"]=None
        result=self.send({"type":"attempt","stage":stage,"inputs":sent,"delivery":delivery})
        require(result["delivery"]==delivery,"policy execution mailbox lineage")
        require(result["type"]=="attempt" and result["stage"]==stage,"wrong policy role reply")
        require(result["inputDigests"]=={key:digest(path) if path.is_file() else None for key,path in inputs.items()},
                "issued request differs from the real handoff")
        if reason:
            require(result["exit"]==3 and result["result"]["reason"]==reason and result["before"]==result["after"],
                    "held case changed the role-private issue ledger")
        else:require(result["exit"]==0 and result["result"]["status"] in ("issued_locally","idempotent"),
                     "isolated issue not accepted")
        self.events.append(result)
        return result

    def finalize(self,stage,folder,expected):
        result=self.send({"type":"finalize","stage":stage})
        require(result["type"]=="finalized" and result["stage"]==stage,"wrong policy role finalization")
        receipt=folder/f"issue-receipt-{stage}.json"
        signature=folder/f"issue-receipt-{stage}.sig"
        proof=folder/f"policy-stage-proof-{stage}.json"
        seal=folder/f"policy-stage-proof-{stage}.sig"
        for path,key in ((receipt,"receipt"),(signature,"signature"),(proof,"signedProof"),(seal,"proofSignature")):
            exclusive(path,result[key])
        require(json.loads(receipt.read_bytes())==expected,"policy role signed a different result")
        db=folder/"policies.sqlite"
        if stage==1:
            require(result["ledger"] is None and result["ledgerSha256"] is None and not db.exists(),
                    "brokerless hold caused a policy ledger")
        else:
            exclusive(db,result["ledger"])
            require(digest(db)==result["ledgerSha256"],"policy role export drift")
        signed_proof=json.loads(proof.read_bytes())
        require(signed_proof["stage"]==stage and signed_proof["receiptSha256"]==digest(receipt) and
                signed_proof["ledgerSha256"]==result["ledgerSha256"],"policy stage seal inconsistent")
        self.proof={"documentSha256":digest(proof),"signatureSha256":digest(seal),"ledgerSha256":result["ledgerSha256"]}
        return receipt,signature,proof,seal

    def snapshot(self,stage,out):
        require(self.carrier.boundary(True)==self.info and inventory(self.app)==self.installed,
                "policy runtime install no longer matches")
        target=out/"nodes/n281/policy-issuer"
        shutil.copytree(self.app,target)
        save(out/"technical/f04-policy-issuer.json",{"stage":stage,"system":"n281","role":"policy-register",
             "application":"n281:/apps/policy-issue","runtime":self.info,"inside":self.inside,
             "namespacePid":self.namespace_pid,"privateKeyExported":False,"installed":inventory(target),
             "publicKeySha256":self.public_sha,"stageProof":self.proof,
             "pulls":[p for p in self.pulls if p["stage"]==stage],
             "execution":[{k:v for k,v in event.items() if k!="result"}
                          for event in self.events if event["stage"]==stage],
             "ledgerBoundary":"original policy issue executes in private tmpfs; retained host database is an export"})

    def close(self):
        return self.stop_actor("policy-register",lambda ack:ack["type"]=="quit" and ack["privateKeyExported"] is False)

    def stop_actor(self,role,check):
        try:
            require(self.child.poll() is None,"policy worker exited unexpectedly")
            ack=self.send({"type":"quit"})
            require(check(ack),"role worker close not acknowledged")
            self.child.stdin.close()
            require(self.child.wait(timeout=10)==0,"policy worker exited unsuccessfully")
        except BaseException as error:
            try:self.carrier.cleanup()
            except Exception as cleanup:error.add_note("policy cleanup: "+str(cleanup))
            if self.child.poll() is None:
                self.child.kill()
                self.child.wait(timeout=5)
            raise
        return {"namespacePid":self.namespace_pid,"role":role,"exit":self.child.returncode,
                "actorQuit":True,**self.carrier.cleanup()}
