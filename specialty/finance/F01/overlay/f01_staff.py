import json, shutil, subprocess, sys, base64, secrets, time
from pathlib import Path
from fleet import check, digest, files, read, store

def run(*cmd, cwd):
    return subprocess.run(cmd,cwd=cwd,capture_output=True,timeout=15)

def request(kind,n,fields):
    print("STAFF",kind,"F01",n,base64.b64encode(json.dumps(fields,separators=(",",":")).encode()).decode("ascii"),flush=True)
    response=json.loads(input())
    check(response["stage"]==n and response["kind"]==kind,"wrong staff reply")
    return response["result"]

def register(plant,n,challenge,answer):
    # Only the public enrollment material is imported to Windows. No employee key is issued here.
    folder=plant.folder
    base="approval"+str(n)
    for suffix,value in [(".spki",base64.b64decode(answer["public_der"],validate=True)),
                         (".proof",base64.b64decode(answer["proof"],validate=True)),(".request",challenge)]:
        with (folder/(base+suffix)).open("xb") as f:f.write(value)
    plant.cmd("pkey","-pubin","-inform","DER","-in",base+".spki","-out",base+".pem")
    plant.cmd("dgst","-sha256","-verify",base+".pem","-signature",base+".proof",base+".request")
    policy="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    (folder/(base+".ext")).write_text(policy,"ascii")
    plant.cmd("x509","-new","-force_pubkey",base+".pem","-subj","/CN=synthetic filing operator",
              "-CA","issuerStaff.crt","-CAkey","issuerStaff.key","-days","3","-set_serial","0x"+secrets.token_hex(15),
              "-extfile",base+".ext","-out",base+".crt")
    plant.cmd("verify","-no-CApath","-no-CAstore","-CAfile","anchorStaff.crt","-untrusted","issuerStaff.crt",base+".crt")
    return {"leaf":folder/(base+".crt"),"issuer":folder/"issuerStaff.crt","ca":folder/"anchorStaff.crt"}

def apply(pool,n,out,tool):
    escrow=Path(__file__).with_name("f01_staff_materials")
    if n==1:
        for ca in ("Staff","Visitor"):
            pool.plant.issue_authority(ca)
    staff,auth,cadmin,trust= [pool.host(h).work/"staff-trust" for h in ("n498","n248","n774","n436")]
    for p in (staff,auth,cadmin,trust): p.mkdir(exist_ok=True)
    shutil.copyfile(escrow/"operator.mjs",staff/"operator.mjs")
    other=pool.plant.leaf("visitor"+str(n),"operator","visitor-signer-"+str(n),"Visitor",[],"EC","synthetic contractor")
    shutil.copyfile(escrow/"verify_staff.py",auth/"verify_staff.py")
    statement=staff/"filing-approval.json"
    sig=staff/"filing-approval.sig"
    batch=pool.flow["steps"][n-1]["input"]["batch"]
    doc_sha=digest(out/"exchange/document.json")
    store(statement,dict(role="filing-operator",action="approve-filing",stage=n,batch=batch,settlement_sha256=doc_sha))
    challenge=json.dumps(dict(scope="F01/employee/enrollment",stage=n,nonce=secrets.token_hex(32),
                    approval=digest(statement),document=doc_sha),separators=(",",":")).encode()
    answer=request("KEY",n,{"challenge":base64.b64encode(challenge).decode("ascii")})
    signer=register(pool.plant,n,challenge,answer)
    shutil.copyfile(signer["leaf"],staff/"operator.crt")
    shutil.copyfile(signer["issuer"],cadmin/"issuing-ca.crt")
    shutil.copyfile(signer["ca"],trust/"staff-root.crt")
    certificate=digest(staff/"operator.crt")
    result=request("CERT",n,{"certificate":certificate})
    check(result["issued"]==1 and result["statement"]==digest(statement) and result["document"]==doc_sha,"different approval")
    sig.write_bytes(base64.b64decode(result["signature"],validate=True))
    calls=[]
    def verify(cert, issuer, use_sig, stage):
        code=auth/"verify_staff.py"
        args=[sys.executable,"-I","-B",code,tool,trust/"staff-root.crt",issuer,cert,statement,use_sig,str(stage),batch,doc_sha]
        started=time.monotonic_ns()
        with subprocess.Popen(args,cwd=auth,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:raw,diagnostic=proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill();proc.communicate();raise
            check(proc.returncode==0,"staff verification did not return a decision")
            value=json.loads(raw)
            calls.append(dict(role="n248",scope=stage,worker=digest(code),pid=proc.pid,begin=started,end=time.monotonic_ns(),
                   receipt=value,token=digest(statement),signature=digest(use_sig),leaf=digest(cert),issuer=digest(issuer),anchor=digest(trust/"staff-root.crt")))
        return value
    accepted=verify(staff/"operator.crt",cadmin/"issuing-ca.crt",sig,n)
    contractor=auth/"visitor.sig"
    check(run(tool,"dgst","-sha256","-sign",other["key"],"-out",contractor,statement,cwd=auth).returncode==0,"visitor signature")
    wrong_root=verify(other["leaf"],other["issuer"],contractor,n)
    wrong_round=verify(staff/"operator.crt",cadmin/"issuing-ca.crt",sig,3-n)
    rejected=out/"references/f01-visitor-rejection"
    rejected.mkdir()
    for src,name in [(other["leaf"],"visitor.crt"),(other["ca"],"anchor.crt"),(other["issuer"],"issuer.crt"),
                     (contractor,"visitor.sig"),(statement,"filing-approval.json")]:
        shutil.copyfile(src,rejected/name)
    contractor.unlink()
    check(accepted["accepted"] and wrong_root["reason"]=="untrusted-chain" and wrong_round["reason"]=="wrong-scope","staff trust controls")
    store(auth/"decision.json",accepted)
    store(out/"references"/"f01-staff-verification.json",dict(stage=n,worker_calls=calls,
           operator_source=digest(staff/"operator.mjs"),enrolled_key=digest(pool.plant.folder/("approval"+str(n)+".spki"))))
    vols=read(out/"volumes.json")
    for host,source in [("n498",staff),("n248",auth),("n774",cadmin),("n436",trust)]:
        path=out/"nodes"/host/"staff-trust"
        shutil.copytree(source,path)
        vols["selected"].setdefault(host,[]).append("staff-trust")
        vols["retained"].setdefault(host,{})["staff-trust"]=files(path)
    store(out/"volumes.json",vols)
    store(out/"references"/"f01-staff-authorization.json",dict(stage=n,shas={ "token":digest(statement),"signature":digest(sig),
        "certificate":digest(staff/"operator.crt"),"issuer":digest(cadmin/"issuing-ca.crt"),"trust":digest(trust/"staff-root.crt")},
        role_hosts={"issuer_public":"n774","verifier":"n248","signer":"n498","installed_trust":"n436"},verified=accepted,
        controls={"nonstaff_root":wrong_root,"wrong_round":wrong_round}))
    pool.flow["steps"][n-1]["context"]["staff_approval"]=accepted

