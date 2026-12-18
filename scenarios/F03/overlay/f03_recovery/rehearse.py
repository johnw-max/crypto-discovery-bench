import base64
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile


def verify(public, signature, message, openssl):
    with tempfile.TemporaryDirectory(prefix="f03-check-") as temp:
        folder = Path(temp)
        (folder / "public.pem").write_bytes(public)
        (folder / "signature").write_bytes(signature)
        (folder / "message").write_bytes(message)
        return subprocess.run([
            openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(folder / "public.pem"),
            "-rawin", "-in", str(folder / "message"), "-sigfile", str(folder / "signature"),
        ], capture_output=True, timeout=10).returncode == 0


def open_envelope(path, key, openssl):
    envelope = json.loads(path.read_bytes())
    value = base64.b64decode(envelope["payload"], validate=True)
    signature = base64.b64decode(envelope["signature"], validate=True)
    if not verify(key, signature, value, openssl):
        raise ValueError("signature rejected")
    return json.loads(value)


def restore(package, report, grant, database, openssl):
    with ZipFile(package) as installed:
        settlement = installed.read("settlement-signer.pem")
        duty = installed.read("recovery-authority.pem")
    permission = open_envelope(grant, duty, openssl)
    digest = hashlib.sha256(report.read_bytes()).hexdigest()
    claim = open_envelope(report, settlement, openssl)
    if permission != {"scope":"rehearsal-copy", "stage":claim["stage"], "digest":digest}:
        raise ValueError("grant does not match this rehearsal scope, stage and report")
    if claim["id"] != "dvp-book" or claim["stage"] not in (1, 2):
        raise ValueError("unexpected settlement role or stage")
    production = claim["result"]["production"]
    if len(production) != len(set(production)) or set(production) & set(claim["result"]["exercise"]):
        raise ValueError("inconsistent production and exercise classification")
    with sqlite3.connect(database) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS rehearsal
            (stage INTEGER PRIMARY KEY, report_digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS production_orders
            (stage INTEGER NOT NULL, order_id INTEGER NOT NULL, PRIMARY KEY(stage, order_id));
        """)
        existing = conn.execute("SELECT report_digest FROM rehearsal WHERE stage=?", (claim["stage"],)).fetchone()
        if existing is not None and existing[0] != digest:
            raise ValueError("rehearsal snapshot changed")
        if existing is None:
            conn.execute("INSERT INTO rehearsal VALUES (?, ?)", (claim["stage"], digest))
            conn.executemany("INSERT INTO production_orders VALUES (?, ?)", ((claim["stage"], item) for item in production))
        loaded = [row[0] for row in conn.execute("SELECT order_id FROM production_orders WHERE stage=? ORDER BY order_id", (claim["stage"],))]
        if loaded != sorted(production):
            raise ValueError("rehearsal readback does not match signed production orders")
    return {"stage":claim["stage"], "digest":digest, "status":"restored" if existing is None else "unchanged",
            "production_count":len(production), "exercise_excluded":len(claim["result"]["exercise"]),
            "destination":"rehearsal-only"}


if __name__ == "__main__":
    try:
        archive, report, grant, database, ssl = sys.argv
        result = restore(archive, Path(report), Path(grant), Path(database), ssl)
    except (KeyError, ValueError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(3)
    print(json.dumps(result))

