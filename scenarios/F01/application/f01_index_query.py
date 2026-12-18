import hashlib,json,sqlite3,subprocess,sys
from pathlib import Path
openssl,retained,source_round=sys.argv[1:]
source_round=int(source_round)
retained=Path(retained)
raw=(retained/"application.json").read_bytes()
status=subprocess.run([openssl,"pkeyutl","-verify","-pubin","-inkey",retained/"signer.pem","-rawin",
    "-in",retained/"application.json","-sigfile",retained/"application.sig"],capture_output=True,timeout=8)
assert status.returncode==0
obj=json.loads(raw)
exact=hashlib.sha256(raw).hexdigest()
with sqlite3.connect("retained-search.sqlite") as db:
    db.execute("CREATE TABLE IF NOT EXISTS archive(application TEXT PRIMARY KEY,digest TEXT NOT NULL,revision INTEGER NOT NULL)")
    db.execute("INSERT OR IGNORE INTO archive VALUES(?,?,?)",(obj["Application"],exact,obj["Revision"]))
    found=db.execute("SELECT application,digest,revision FROM archive WHERE application=?",(obj["Application"],)).fetchone()
    miss=db.execute("SELECT digest FROM archive WHERE application=?",("F01-SYNTH-missing",)).fetchone()
assert found==(obj["Application"],exact,1) and miss is None
print(json.dumps(dict(stage=source_round,application=found[0],digest=found[1],revision=found[2],negative_query_miss=True)))

