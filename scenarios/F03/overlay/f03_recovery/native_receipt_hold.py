"""Run F03's isolated receipt quarantine from original verified role outputs."""
from pathlib import Path
import json
import shutil
from fleet import check, digest, files, read, store


class ReceiptHold:
    roles=("cash-wire","exceptions","pair-desk")

    def __init__(self, recovery):
        self.recovery=recovery
        self.host=recovery.pool.host("n983")
        self.source=recovery.root/"repos/n983/apps/receipt-hold"
        self.source.mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parent/"receipt-hold.mjs",self.source/"receipt-hold.mjs")
        self.keys=self.host.work/"trusted"
        self.keys.mkdir()
        self.ledger=self.host.work/"received-cash.sqlite"

    def stage(self,n,out):
        registry=read(self.recovery.root/"role-identities.json")["signers"]
        packets=[]
        for role in self.roles:
            offered=out/f"nodes/svc-{role}/unit/signer.pem"
            check(digest(offered)==registry[role],"unexpected source signer")
            frozen=self.keys/(role+".pem")
            if n==1:shutil.copyfile(offered,frozen)
            check(digest(frozen)==digest(offered),"quarantine source signer changed")
            packets.append(out/f"transactions/{role}.json")

        command=[self.recovery.node,"--disable-warning=ExperimentalWarning",self.source/"receipt-hold.mjs",str(n)]
        def invoke(label,paths):
            before=digest(self.ledger) if self.ledger.exists() else None
            data=self.recovery.invoke(label,[*command,*paths,self.keys,self.ledger],self.host.work)
            after=digest(self.ledger) if self.ledger.exists() else None
            self.recovery.receipts[-1].update(database_before=before,database_after=after)
            return json.loads(data)
        result=invoke("quarantine checks signed receipt and settlement outcomes",packets)
        check(result["result"]=="recorded","quarantine ledger write")
        before=digest(self.ledger)
        replay=invoke("repeat identical quarantine intake",packets)
        check(replay["result"]=="unchanged" and digest(self.ledger)==before,"quarantine replay modified ledger")
        note=out/"nodes/n983/receipt-hold"
        note.mkdir(parents=True)
        shutil.copyfile(self.ledger,note/self.ledger.name)
        shutil.copytree(self.keys,note/"trusted-signers")
        volume=read(out/"volumes.json")
        volume["selected"].setdefault("n983",[]).append("receipt-hold")
        volume["retained"].setdefault("n983",{})["receipt-hold"]=files(note)
        store(out/"volumes.json",volume)
        store(out/"technical/f03-receipt-hold.json",{
           "stage":n,"sources":{role:digest(packet) for role,packet in zip(self.roles,packets)},
           "result":result,"replay":replay["result"],"evidence":files(note)})
