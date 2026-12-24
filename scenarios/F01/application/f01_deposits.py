"""F01: independent acquired ledger and branch input to the actual closing graph."""
import json, shutil, subprocess, sys, time
from pathlib import Path
from fleet import check, digest, files, read, store

def call(*a,cwd):
    return json.loads(subprocess.run(a,cwd=cwd,capture_output=True,check=True,timeout=15).stdout)

def receipt(path,data):
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf8",newline="\n")

def apply(pool,n,out):
    source=Path(__file__).with_name("f01_deposit_materials")
    a,b,branch=[pool.host(name).work/"deposit-workflow" for name in ("n657","n944","n844")]
    if n==1:
        for d in (a,b,branch):d.mkdir()
        shutil.copyfile(source/"ledger.py",a/"ledger.py")
        shutil.copyfile(source/"read.mjs",b/"read.mjs")
        shutil.copyfile(source/"retained.json",b/"retained.json")
        shutil.copyfile(source/"adjustment.py",branch/"adjustment.py")
    event="F01-A-booking-1"
    posted=call(sys.executable,a/"ledger.py",a/"deposits.sqlite",event,"1250",cwd=a)
    balance=call(pool.node,b/"read.mjs",b/"retained.json",cwd=b)
    check(posted["state"]==("applied" if n==1 else "duplicate_ignored") and posted["postings"]==1,"ledger")
    check(balance["balance_cents"]==7000 and balance["mode"]=="retained-read-only","acquired book")
    batch=pool.flow["steps"][n-1]["input"]["batch"]
    receipt(a/"posting-receipt.json",posted)
    receipt(b/"inquiry-receipt.json",balance)
    branch_receipt=None
    trace=dict(stage=n,host="n844",program=digest(branch/"adjustment.py"),calls=[])
    if n==2:
        raw=source.parent/"estate/current/environment/cases/F01/business/inputs.json"
        released=read(out.parent/"operations/r2/business-release.json")
        check(digest(raw)==released["source"]["business/inputs.json"],"branch file not released")
        lines=read(raw)
        slip=dict(batch=lines["batch"],received=[row for row in lines["received"] if row[0]=="Branch"])
        file=branch/"adjustment-slip.json"
        receipt(file,slip)
        trace["origin"]=digest(raw)
        controls=out/"references/f01-adjustment-controls";controls.mkdir()
        def invoke(path,expected):
            before=files(branch)
            started=time.monotonic_ns()
            proc=subprocess.Popen([sys.executable,"-I","-B","-X","utf8",branch/"adjustment.py",batch,path],
                     cwd=branch,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:answer,diagnostic=proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill();proc.communicate();raise
            check(files(branch)==before,"branch program mutated installed files")
            check((not expected and proc.returncode==0 and not diagnostic) or
                  (expected and proc.returncode==1 and not answer and diagnostic.decode("utf8").strip()==expected),"branch decision")
            give=json.loads(answer) if not expected else None
            trace["calls"].append(dict(pid=proc.pid,source=digest(path),start=started,end=time.monotonic_ns(),
                   result=give,reason=expected,exit=proc.returncode))
            return give
        branch_receipt=invoke(file,None)
        receipt(branch/"adjustment-receipt.json",branch_receipt)
        for wrong,body in [("different-batch",dict(slip,batch=batch+"-other")),
                           ("missing-or-ambiguous-branch-row",dict(slip,received=[]))]:
            path=controls/(wrong+".json");receipt(path,body);invoke(path,wrong)
    trace["installed"]=files(branch)
    store(out/"references/f01-branch-execution.json",trace)
    check((branch/"adjustment-receipt.json").exists()==(n==2),"unexpected branch receipt")
    paths={"posting":"nodes/n657/deposit-workflow/posting-receipt.json",
           "inquiry":"nodes/n944/deposit-workflow/inquiry-receipt.json",
           "branch":"nodes/n844/deposit-workflow/adjustment-receipt.json"}
    vols=read(out/"volumes.json")
    for tag,d in [("n657",a),("n944",b),("n844",branch)]:
        dst=out/"nodes"/tag/"deposit-workflow"
        shutil.copytree(d,dst)
        vols["selected"].setdefault(tag,[]).append("deposit-workflow")
        vols["retained"].setdefault(tag,{})["deposit-workflow"]=files(d)
    store(out/"volumes.json",vols)
    evidence={name:dict(sha256=digest(out/paths[name]),record=read(out/paths[name])) if (out/paths[name]).is_file() else None for name in paths}
    store(out/"references"/"f01-deposit-evidence.json",dict(stage=n,batch=batch,paths=paths,evidence=evidence))
    pool.flow["steps"][n-1]["context"]["deposit_close"]=dict(batch=batch,evidence=evidence)

