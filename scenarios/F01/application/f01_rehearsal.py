"""F01 n580 signed-record rehearsal; no authority to alter either real lane."""
import json,shutil,subprocess,time
from pathlib import Path
from fleet import check,digest,files,read,store

def apply(pool,n,out,tool):
    host=pool.host("n580")
    folder=host.work/"integration-rehearsal"/f"r{n}"
    folder.mkdir(parents=True)
    shutil.copyfile(Path(__file__).with_name("f01_rehearsal.mjs"),folder/"rehearsal.mjs")
    valid=out/"nodes/loan-vault-n636/retained-loan"
    for a,b in [("application.json","retained.json"),("application.sig","legacy.sig"),("signer.pem","legacy.pem")]:
        shutil.copyfile(valid/a,folder/b)
    private=pool.plant.folder
    def run(*args):
        result=subprocess.run(args,cwd=folder,capture_output=True,timeout=15)
        check(result.returncode==0,result.stderr[-1400:])
        return result.stdout
    if n==1:
        for key in ("rehearsal-candidate","rehearsal-authority"):
            run(tool,"genpkey","-algorithm","ED25519","-out",private/(key+".key"))
    for src,dst in [("rehearsal-candidate","candidate.pem"),("rehearsal-authority","pilot-authority.pem")]:
        run(tool,"pkey","-in",private/(src+".key"),"-pubout","-out",dst)
    def sign(key,source,target):
        run(tool,"pkeyutl","-sign","-inkey",private/(key+".key"),"-rawin","-in",source,"-out",target)
    sign("rehearsal-candidate","retained.json","candidate.sig")
    for name in ("legacy","candidate"):
        data=(folder/(name+".sig")).read_bytes()
        (folder/("bad-"+name+".sig")).write_bytes(bytes([data[0]^1])+data[1:])
    source_digest=digest(valid/"application.json")
    store(folder/"pilot-permission.json",dict(action="validate-only",stage=n,retained_sha256=source_digest))
    sign("rehearsal-authority","pilot-permission.json","pilot-permission.sig")
    calls=[]
    def observe(place,valid):
        material=files(place)
        started=time.monotonic_ns()
        worker=subprocess.Popen([pool.node,place/"rehearsal.mjs",tool],cwd=place,stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:text,diagnostic=worker.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            worker.kill();worker.communicate();raise
        check((valid and worker.returncode==0) or (not valid and worker.returncode!=0 and b"unknown rehearsal scope" in diagnostic),
              "unexpected rehearsal result")
        if not valid:check(files(place)==material and not text,"unauthorized write")
        calls.append(dict(pid=worker.pid,start=started,end=time.monotonic_ns(),installed=material,exit=worker.returncode,
                          reason=None if valid else "unknown rehearsal scope"))
        return json.loads(text) if valid else None
    actual=observe(folder,True)
    check(actual==read(folder/"rehearsal-result.json") and actual["source_sha256"]==source_digest and
          not actual["MigrationAuthorized"] and not actual["production_write"],"pilot should not grant transition")
    check(files(valid)==files(pool.hosts["loan-vault-n636"].work/"retained/approval"),"retained data modified")
    with __import__("tempfile").TemporaryDirectory(dir=host.work) as tmp:
        copy=Path(tmp)
        for item in folder.iterdir():
            shutil.copyfile(item,copy/item.name)
        wrong=copy/"pilot-permission.json"
        store(wrong,dict(action="migrate-deed-reader",stage=n,retained_sha256=source_digest))
        signer=subprocess.run([tool,"pkeyutl","-sign","-inkey",private/"rehearsal-authority.key","-rawin",
                                "-in",wrong,"-out",copy/"pilot-permission.sig"],cwd=copy,capture_output=True,timeout=15)
        check(signer.returncode==0,"trial control permission signing")
        observe(copy,False)
        evidence=out/"references"/"f01-integration-control"
        evidence.mkdir()
        for item in ("pilot-permission.json","pilot-permission.sig"):
            shutil.copyfile(copy/item,evidence/item)
    store(out/"references/f01-rehearsal-execution.json",dict(stage=n,host=host.name,installed=files(folder),calls=calls))
    scoped=out/"nodes/n580/integration-rehearsal"
    shutil.copytree(folder,scoped)
    v=read(out/"volumes.json")
    v["selected"].setdefault(host.name,[]).append("integration-rehearsal")
    v["retained"].setdefault(host.name,{})["integration-rehearsal"]=files(scoped)
    store(out/"volumes.json",v)
    store(out/"references"/"f01-integration-rehearsal.json",dict(round=n,role="n580",retained_sha256=source_digest,
          output_sha256=digest(scoped/"rehearsal-result.json"),proof=actual,original_retained_unchanged=True,signed_migration_permission_refused=True))

