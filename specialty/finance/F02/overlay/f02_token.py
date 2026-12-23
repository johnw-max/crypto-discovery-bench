"""The original native Linux roles call the networkless software key custodian via stdio."""
from pathlib import Path
import shutil
from fleet import check, digest, files, read, store, clean
from f02_wallet_verify import LAYOUT, verify_wallet
from f02_wallet_carrier import Port,Custody

ROOT=Path(__file__).resolve().parent
class Wallet:
    def __init__(self,pool,node):
        self.home={}
        self.round=0
        self.link=self.vault=None
        for role,(host,area,sources) in LAYOUT.items():
            work=pool.host(host).work/area
            work.mkdir()
            self.home[role]=work
            for f in sources:
                shutil.copyfile(ROOT/"f02-assets"/f,work/f)
        code=pool.root/'wallet-isolate-code'
        code.mkdir()
        for f in ('wallet-policy.json','wallet-custody.mjs'):
            shutil.copyfile(self.home['custody']/f,code/f)
        cwd=self.home["custody"]
        try:
            self.vault=Custody(code)
            self.session=self.vault.session
            self.link=Port([node,cwd/"wallet-link.mjs"],cwd,clean(cwd))
            initial=self.link.receive()
            check(initial["kind"]=="ready" and initial["platform"]=="linux" and initial["pid"]==self.link.proc.pid,"native Linux clients")
            self.clients=initial
            self.actors=dict(initial['actors'],custody=self.vault.runtime['pid'])
            check(set(self.actors)==set(LAYOUT) and len(set(self.actors.values()))==3,"wallet role identity")
        except BaseException:
            self.retire()
            raise
    def stage(self,n,out):
        check(n==self.round+1 and n in (1,2),"wallet stage")
        self.round=n
        dirs={role:d/f"round-{n}" for role,d in self.home.items()}
        for p in dirs.values():p.mkdir()
        issuer=dirs["issuer"]
        receiver=dirs["consumer"]
        custody=dirs["custody"]
        source=out/"nodes/bridge/partner-conversion/retained.json"
        captures=out/"nodes/metro/terminal-capture/capture-export.csv"
        for original in (source,captures):shutil.copyfile(original,issuer/original.name)
        held=self.vault.drive(self.link,dict(kind='stage',stage=n,**self.clients['actors']),'held')
        accepted=receiver/"accepted.json"
        check(held["stage"]==n and digest(receiver/"before-release.json")==held["sha"] and
              not accepted.exists() and (receiver/"token.kwp").is_file(),"no intake hold")
        store(custody/"held.json",dict(stage=n,request=digest(receiver/"token.kwp"),receipt=held["sha"],accepted_exists=accepted.exists()))
        done=self.vault.drive(self.link,dict(kind='resume'),'complete')
        store(custody/'custody-audit.json',done['audit'])
        store(custody/'installed.json',done['install'])
        store(custody/'isolation.json',dict(stage=n,session=self.session,container=self.vault.checkpoint(),
              runtime=self.vault.runtime,link=self.clients,code=digest(self.home['custody']/'wallet-link.mjs')))
        check(done["stage"]==n and done["session"]==self.session and done["accepted"]==digest(accepted),"wallet handoff")
        audit=read(custody/"custody-audit.json")
        check(audit["actors"]==self.actors and audit["session"]==self.session,"wallet custody drift")
        result=read(receiver/"resolution.json")
        replay=None
        if n==2:
            replay=dict(expected_previous=1,state="held_wrong_round",historical_recheck="accepted",
                        envelope_sha=digest(receiver/"archive-replay-control.kwp"))
        actual=dict(round=n,scope="local isolated software key, native Linux issuer and receiver, no HSM",
                    algorithm="AES-256-KWP",mechanism_registry="tk-live-04",capture=result["capture"],
                    input_sha=digest(issuer/"synthetic-token.json"),envelope_sha=digest(receiver/"token.kwp"),
                    accepted_sha=digest(accepted),source_sha=digest(source),corrupt="rejected_integrity",
                    wrong_key="rejected_integrity",historical_control=replay,session=self.session,
                    actors=self.actors,isolation_sha=digest(custody/"isolation.json"),custody_log=digest(custody/"custody-audit.json"))
        store(receiver/"token-receipt.json",actual)
        volumes=read(out/"volumes.json")
        for role,(host,area,sources) in LAYOUT.items():
            dest=out/"nodes"/host/area
            shutil.copytree(dirs[role],dest)
            for f in sources:shutil.copyfile(self.home[role]/f,dest/f)
            volumes["selected"].setdefault(host,[]).append(area)
            volumes["retained"].setdefault(host,{})[area]=files(dest)
        store(out/"volumes.json",volumes)
        store(out/"technical/f02-wallet-token.json",actual)
        verify_wallet(out,n)

    def retire(self):
        code={}
        try:
            if self.link:code['link']=self.link.close()
        finally:
            if self.vault:code['custody']=self.vault.close()
        return code
    def stop(self):
        try:
            final=self.vault.port.send(dict(kind='stop',session=self.session))
            check(final==dict(kind='stopped',actors=self.actors,stage=self.round,session=self.session),'custodian shutdown')
            done=self.link.send(dict(kind='stop'))
            check(done==dict(kind='stopped',exits={'issuer':0,'consumer':0}),'wallet clients shutdown')
        finally:
            code=self.retire()
        check(code==dict(custody=0,link=0),'wallet link or vault did not stop')
        return dict(session=self.session,actors=self.actors,exit=dict(**done['exits'],custody=code['custody']),
              container=self.vault.boundary['container'],removed=True,native_link_exit=code['link'])
