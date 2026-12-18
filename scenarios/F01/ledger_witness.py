"""A same-window audit of an already closed native deposit step. Reads fixed fixture paths only."""
import json, re, sqlite3, base64, ipaddress
from checks import *

FAILURE={"verified":False,"reason":"refused-mismatched-database-digest"}
LEDGER="n657/deposit-workflow"
AUDIT="n287/deposit-reconciliation"
DAY="n129/closing-control"
BRANCH="n844/deposit-workflow/adjustment-receipt.json"
TEAMS=("source","audit")

def required(n):
    return [LEDGER+"/"+x for x in ("deposits.sqlite","posting-receipt.json","ledger.py")]+[
            AUDIT+"/"+x for x in ("received.sqlite","audit-peer.json","audit.py","audit-result.json")]+[
            DAY+"/"+x for x in ("closing-journal.pem","arrival.json","decision.json")]+[
            "n944/deposit-workflow/inquiry-receipt.json"]+([BRANCH] if n==2 else [])

def linked(root,n):
    rd=root/f"round-{n}"; nodes=rd/"nodes"
    current={rel:digest(nodes/rel) for rel in required(n)}
    actual=read(nodes/AUDIT/"audit-result.json")
    need(current[AUDIT+"/audit.py"]==digest(KIT/"f01_ledger_audit_worker.py"),"audit application")
    return dict(stage=n,native=actual,source_hashes=current)

def observe_work(root,n,binding):
    no_future(root,n)
    hosts=[p for p in root.parent.iterdir() if re.fullmatch(r"institution-[a-z0-9_]{8}",p.name)]
    need(len(hosts)==1,"no unique live host tree")
    area=hosts[0]
    need(area.resolve()==area and not area.is_symlink(),"workspace not canonical")
    need({p.name for p in (area/AUDIT).iterdir()}=={f"r{k}" for k in range(1,n+1)},"unexpected audit generation")
    need((area/BRANCH).exists()==(n==2),"branch release")
    for suffix in ("-wal","-shm","-journal"):
        need(not (area/LEDGER/("deposits.sqlite"+suffix)).exists(),"ledger is still open for writing")
    observed={}
    for rel,expected in binding["source_hashes"].items():
        chosen=rel.replace(AUDIT+"/",AUDIT+f"/r{n}/")
        path=area/chosen
        need(path.resolve()==path and path.is_file() and path.stat().st_nlink==1,"role file alias")
        measured=digest(path)
        need(expected==measured,"live vs retained "+rel)
        observed[chosen]=measured
    return area,observed

def verify_phase(packet,mapped,n):
    need(packet["round"]==n and packet["binding"]==mapped,"stale deposit response")
    need(packet["mode"]=="internal-container" and packet["origin"]!=packet["auditor"],"non-independent execution")
    need(packet["installed_origin"]==packet["origin_readback"] and packet["installed_audit"]==packet["auditor_readback"],"installed inputs")
    need(packet["installed_origin"]["origin.sqlite"]==packet["installed_audit"]["received.sqlite"]==mapped["native"]["ledger_sha256"],"source identity")
    need(packet["original_audit_source"]==mapped["source_hashes"][AUDIT+"/audit.py"] and
         packet["working_copy_audit_sha256"]==packet["installed_audit"]["audit.py"],"audit implementation")
    native=mapped["native"]; good=packet["actual"]
    need({k:v for k,v in native.items() if k!="source_cert_sha256"}=={k:v for k,v in good.items() if k!="source_cert_sha256"}
         and good["source_cert_sha256"]!=native["source_cert_sha256"] and packet["control"]==FAILURE,"independent TLS audit mismatch")
    network=ipaddress.ip_network(packet["network"])
    need(network.subnet_of(ipaddress.ip_network("10.247.94.0/24")) and network.prefixlen==29 and packet["internal"],"ledger network")
    first=list(network.hosts())
    for ix,role in enumerate(TEAMS):
        actor=packet["isolation"][role]
        need(actor==dict(role=role,id=packet["origin" if role=="source" else "auditor"],uid=65521+ix,
            address=str(first[ix+1]),isolated=True,read_only=True,published=False,input_read_only=True,image=packet["image"]),"isolation mismatch")
    expected=[dict(stage=n,status=200,peer=str(first[2]),digest=good["response_sha256"],
                   route=f"/archive/{n}",protocol="TLSv1.3")]*2
    need(packet["calls"]==expected,"server did not see one primary and one control call")
    need(packet["work_before"]==packet["work_after"]=={rel.replace(AUDIT+"/",AUDIT+f"/r{n}/"):v
            for rel,v in mapped["source_hashes"].items()},"working ledger drift")
    need(packet["clean"]==dict(containers=[],network=[],errors=[]),"ledger not cleaned")
    need(packet["observed_ns"]<packet["verified_ns"]<packet["cleaned_ns"],"ledger sequence")
