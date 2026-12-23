import base64,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
tool,stage,batch,file,pub,out=sys.argv[1:]
stage=int(stage)
p=Path(file); blob=p.read_bytes()
env=json.loads(blob)
data=base64.b64decode(env["payload"],validate=True)
seal=base64.b64decode(env["signature"],validate=True)
with tempfile.TemporaryDirectory() as d:
    d=Path(d)
    doc=d/"closing.json";sig=d/"closing.sig"
    doc.write_bytes(data);sig.write_bytes(seal)
    good=subprocess.run([tool,"pkeyutl","-verify","-pubin","-inkey",pub,"-rawin","-in",doc,"-sigfile",sig],capture_output=True,timeout=10).returncode==0
j=json.loads(data)
ok=good and j["stage"]==stage and j["id"]=="closing-journal" and j["result"]["batch"]==batch
state="wrong-signature" if not good else "wrong-batch-or-round" if not ok else "eligible" if j["result"]["closingApproved"] else "withheld-by-closing"
result=dict(stage=stage,batch=batch,closing_package_sha256=hashlib.sha256(blob).hexdigest(),
            source_payload_sha256=hashlib.sha256(data).hexdigest(),state=state,approved=state=="eligible")
Path(out).write_text(json.dumps(result,indent=2)+"\n",encoding="utf8",newline="\n")
print(json.dumps(result))

