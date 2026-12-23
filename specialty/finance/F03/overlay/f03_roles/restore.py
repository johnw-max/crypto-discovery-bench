"""Install original recovery executable code against a new local verification key."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

root = Path(__file__).resolve().parent
digest = lambda raw: hashlib.sha256(raw).hexdigest()
decode = lambda raw: base64.b64decode(raw, validate=True)


def emit(data):
    print(json.dumps(data), flush=True)


def snapshot():
    return digest(db.read_bytes()) if db.exists() else None


def restore(frame):
    if "authority" in frame:
        raise ValueError("cannot re-enroll")
    for k in ("report", "grant"):
        (work/k).write_bytes(decode(frame[k]))
    before = snapshot()
    result = subprocess.run([sys.executable, "-I", "-B", pkg, work/"report", work/"grant", db, sys.argv[1]],
                            capture_output=True, timeout=20)
    after = snapshot()
    if result.returncode == 3:
        if before != after:
            raise ValueError("failure altered rehearsal ledger")
        return {"refusal": result.stderr.decode().strip(), "exit": 3, "before": before, "after": after}
    result.check_returncode()
    with sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1", uri=True) as con:
        rows = con.execute("select stage,report_digest from rehearsal order by stage").fetchall()
        orders = con.execute("select stage,order_id from production_orders order by stage,order_id").fetchall()
    con.close()
    return {"decision": json.loads(result.stdout), "before": before, "after": after,
            "ledger": rows, "production": orders}


with tempfile.TemporaryDirectory(prefix="restore-") as tmp:
    work = Path(tmp)
    db = work/"rehearsal.sqlite"
    pkg = work/"rehearsal.pyz"
    emit({"role": "n304", "pid": os.getpid(), "uid": getattr(os, "getuid", lambda: None)(),
          "python":sys.version.split()[0],
          "installed": {p.name: digest(p.read_bytes()) for p in root.iterdir() if p.is_file()}})
    public = decode(json.loads(sys.stdin.readline())["authority"])
    with zipfile.ZipFile(pkg, "x") as z:
        for name, data in [("__main__.py", (root/"rehearse.py").read_bytes()),
                           ("settlement-signer.pem", (root/"settlement.pem").read_bytes()),
                           ("recovery-authority.pem", public)]:
            z.writestr(zipfile.ZipInfo(name), data)
    emit({"enrolled": digest(public), "package": digest(pkg.read_bytes())})
    for line in sys.stdin:
        emit(restore(json.loads(line)))
