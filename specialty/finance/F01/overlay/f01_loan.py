"""F01 derivative loan intake / separate retained-record vault."""
import csv, shutil, subprocess
from pathlib import Path
from fleet import files, digest, read, store, check

VHOST = "loan-intake-n570"
AHOST = "loan-vault-n636"

def register(pool, bank):
    pool.host(VHOST); pool.host(AHOST)
    path = bank / "cmdb-export.csv"
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    header=rows[0]
    if "Owner" not in header:
        header.append("Owner")
        for row in rows[1:]:
            row.append("")
    for name, host, owner in [
        ("Lending Operations", VHOST, "Lending Operations"),
        ("Loan Document Custody", AHOST, "Records Custody"),
    ]:
        idx=header.index("Name")
        matches=[row for row in rows[1:] if row[idx]==name]
        check(len(matches)==1, "original business system registration")
        row=matches[0]
        row[header.index("Owner")]=owner
        hi=header.index("Hosts")
        row[hi]=";".join(filter(None,[row[hi],host]))
    with path.open("w",encoding="utf-8",newline="") as f:
        csv.writer(f,lineterminator="\n").writerows(rows)

def verify_sig(tool,folder,key):
    return subprocess.run([str(tool),"pkeyutl","-verify","-pubin","-inkey",str(key),
        "-rawin","-in",str(folder/"application.json"),"-sigfile",str(folder/"application.sig")],
        capture_output=True,timeout=10).returncode==0

def apply(pool,n,out,tool):
    vendor=pool.host(VHOST).work
    vault=pool.host(AHOST).work
    binary=vendor/"vendor-install"/"loan-signer.elf"
    binary.parent.mkdir(exist_ok=True)
    if n==1:
        shutil.copy2(Path(__file__).with_name("loan-signer.elf"),binary)
        binary.chmod(0o700)
    current=vendor/"vintages"/f"r{n}"
    current.mkdir(parents=True)
    retained=vault/"retained"/"approval"
    prior=digest(retained/"application.json") if n==2 else None
    subprocess.run([str(binary),str(current),str(n),*([prior] if prior else [])],
        check=True,capture_output=True,timeout=10)
    if n==1:
        shutil.copytree(current,retained)
    review(out,pool,n,tool,current,retained,binary,prior)

def review(out,pool,n,tool,current,retained,binary,prior):
    check(verify_sig(tool,current,current/"signer.pem"),"active loan evidence")
    check(verify_sig(tool,retained,retained/"signer.pem"),"retained loan evidence")
    if n==2:
        check(not verify_sig(tool,current,retained/"signer.pem"),"stale signer accepted")
        check(not verify_sig(tool,retained,current/"signer.pem"),"historical identity overwritten")
        check(read(current/"application.json")["Prior"]==prior,"missing loan lineage")
    dest=out/"nodes"
    volumes=read(out/"volumes.json")
    for host,label,folder in [(VHOST,"vendor-install",binary.parent),(VHOST,"active-loan",current),(AHOST,"retained-loan",retained)]:
        shutil.copytree(folder,dest/host/label)
        volumes["selected"].setdefault(host,[]).append(label)
        volumes["retained"].setdefault(host,{})[label]=files(folder)
    store(out/"volumes.json",volumes)
    (out/"references").mkdir(exist_ok=True)
    store(out/"references"/"f01-loan-evidence.json",dict(round=n,
        signed_active={"host":VHOST,"path":"active-loan","record":digest(current/"application.json"),"signer":digest(current/"signer.pem")},
        signed_retained={"host":AHOST,"path":"retained-loan","record":digest(retained/"application.json"),"signer":digest(retained/"signer.pem")},
        vendor_binary={"host":VHOST,"path":"vendor-install/loan-signer.elf","sha256":digest(binary)},
        prior=prior,cross_key_checks=2 if n==2 else 0, product_scan_performed=False))


def publish_to_reporter(pool,n,out):
    import base64, json
    endpoint=getattr(pool,"loan_endpoint",None)
    dns="loan-vault-report.test"
    if endpoint is None:
        endpoint=pool.loan_endpoint=pool.reserve(AHOST,"loan-report",dns)
    crt=pool.plant.leaf(str(720+n),"site","loan-report-"+str(n),"A",[dns],"EC",dns)
    endpoint.der=crt["meta"]["cert"]
    receipt=read(out/"references"/"f01-loan-evidence.json")
    body={"batch":pool.flow["steps"][n-1]["input"]["batch"],"stage":n,
          "active_record":receipt["signed_active"]["record"],"retained_record":receipt["signed_retained"]["record"]}
    payload=json.dumps(body,separators=(",",":")).encode()
    endpoint.host.send("sites",alias=endpoint.role,mapping={dns:dict(
        chain=crt["chain"].read_text("ascii"),key=crt["key"].read_text("ascii"),
        stage=n,body=base64.b64encode(payload).decode("ascii"))})
    ca=pool.receiver.work/"loan-report-ca.pem"
    shutil.copyfile(crt["ca"],ca)
    cfg={"active":endpoint.peer,"installed_standby":"loan-vault-dr.test","selected":"active","source_ip":pool.receiver.ip}
    folder=pool.receiver.work/"loan-report-config";folder.mkdir(exist_ok=True)
    store(folder/"binding.json",cfg)
    target=out/"nodes"/pool.receiver.name/"loan-report-config"
    shutil.copytree(folder,target)
    vol=read(out/"volumes.json")
    vol["selected"].setdefault(pool.receiver.name,[]).append("loan-report-config")
    vol["retained"].setdefault(pool.receiver.name,{})["loan-report-config"]=files(folder)
    store(out/"volumes.json",vol)
    # This exact running receiver invokes the configured endpoint while handling
    # the original signed settlement input; its existing input is not replaced.
    step=pool.flow["steps"][n-1]
    step["context"]=dict(step["context"],loan_report_stage=n)
    return endpoint,payload

def finish_reporter(pool,n,out,endpoint,payload):
    import hashlib
    actual=read(out/"exchange"/"result.json")["loan_vault_report"]
    calls=endpoint.host.send("traffic",alias=endpoint.role)
    sha=hashlib.sha256(payload).hexdigest()
    check(actual["response_sha256"]==sha and actual["leaf"]==endpoint.der and actual["source_ip"]==pool.receiver.ip,"wrong receiver evidence")
    check(len(calls)==1 and calls[0]["name"]==endpoint.name and calls[0]["status"]==200 and calls[0]["sha256"]==sha,"wrong server evidence")
    store(out/"references"/"f01-loan-report-wire.json",dict(round=n,actor=pool.receiver.name,peer=endpoint.peer,
          client=actual,server=calls,original_input_sha256=digest(out/"exchange"/"document.json"),standby_used=False,
          standby_claim="installed configuration only; reachability not tested"))
    return dict(**endpoint.peer,node=endpoint.host.name,alias=endpoint.role)

