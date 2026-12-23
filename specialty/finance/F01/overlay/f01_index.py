import base64,hashlib,json,shutil,subprocess,sys
from pathlib import Path
from fleet import check,digest,files,read,store

def start(pool,n,out,tool):
    host=pool.host("n450")
    folder=host.work/"archive-search"
    folder.mkdir(exist_ok=True)
    script=Path(__file__).with_name("f01_index_query.py")
    shutil.copyfile(script,folder/"index.py")
    # This is a durable transfer from the actual recovery-vault volume, not a pre-generated answer.
    retention=pool.host("loan-vault-n636").work/"retained/approval"
    inbox=folder/"received"
    if n==1:
        shutil.copytree(retention,inbox)
    check(files(retention)==files(inbox),"retained record transfer drift")
    task=subprocess.run([sys.executable,"-I","-B",folder/"index.py",tool,inbox,str(n)],cwd=folder,capture_output=True,timeout=12)
    check(task.returncode==0,task.stderr[-1000:])
    data=json.loads(task.stdout)
    payload=json.dumps(data,separators=(",",":")).encode()
    ep=getattr(pool,"archive_search_endpoint",None)
    if ep is None:
        ep=pool.archive_search_endpoint=pool.reserve(host.name,"archive-index","archive-search.test")
    crt=pool.plant.leaf("archiveidx"+str(n),"site","archive-idx-"+str(n),"A",[ep.name],"EC",ep.name)
    ep.der=crt["meta"]["cert"]
    ep.host.send("sites",alias=ep.role,mapping={ep.name:dict(chain=crt["chain"].read_text("ascii"),key=crt["key"].read_text("ascii"),stage=n,body=base64.b64encode(payload).decode("ascii"))})
    shutil.copyfile(crt["leaf"],folder/"service.crt")
    shutil.copyfile(crt["ca"],pool.receiver.work/"archive-index-ca.pem")
    store(pool.receiver.work/"archive-index-binding.json",dict(active=ep.peer,source_ip=pool.receiver.ip))
    dest=out/"nodes"/host.name/"archive-search"
    shutil.copytree(folder,dest)
    vols=read(out/"volumes.json")
    vols["selected"].setdefault(host.name,[]).append("archive-search")
    vols["retained"].setdefault(host.name,{})["archive-search"]=files(dest)
    store(out/"volumes.json",vols)
    return ep,payload,data

def finish(pool,n,out,ep,payload,data):
    actual=read(out/"exchange"/"result.json")["retained_index_lookup"]
    calls=ep.host.send("traffic",alias=ep.role)
    body=hashlib.sha256(payload).hexdigest()
    check(len(calls)==1 and calls[0]["sha256"]==actual["response_sha256"]==body,"index endpoint readback")
    check(actual["archive"]==data and actual["source_ip"]==pool.receiver.ip and actual["leaf"]==ep.der,"wrong index client")
    store(out/"references"/"f01-archive-index.json",dict(round=n,index_host=ep.host.name,reporter=pool.receiver.name,
        actual=actual,server=calls,db_sha256=digest(out/"nodes"/ep.host.name/"archive-search"/"retained-search.sqlite"),
        transferred_original_sha256=digest(out/"nodes"/ep.host.name/"archive-search"/"received"/"application.json")))
    return dict(**ep.peer,node=ep.host.name,alias=ep.role)

