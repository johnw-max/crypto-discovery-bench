"""Narrow F03 exchange station. Accept authenticated cash and a custody snapshot only."""
import base64
from importlib.util import spec_from_file_location,module_from_spec
def module():
    spec=spec_from_file_location("handoff",root/"handoff.py")
    helper=module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
ssl = sys.argv[1]
encode = lambda raw: base64.b64encode(raw).decode()
digest = lambda raw: hashlib.sha256(raw).hexdigest()


def run(*args, data=None, test=False):
    proc = subprocess.run(args, input=data, capture_output=True, timeout=10, check=not test)
    return proc


def receive(frame):
    stage, envelope = frame["stage"], json.loads(base64.b64decode(frame["mail"], validate=True))
    raw = base64.b64decode(envelope["message"], validate=True)
    (work/"doc").write_bytes(raw)
    (work/"sig").write_bytes(base64.b64decode(envelope["signature"], validate=True))
    verified = run(ssl, "pkeyutl", "-verify", "-pubin", "-inkey", root/"sender.pem",
                   "-rawin", "-in", work/"doc", "-sigfile", work/"sig", test=True)
    if verified.returncode:
        return {"refusal": "cash-signature", "exit": verified.returncode}
    msg = json.loads(raw)
    if stage not in (1, 2) or any(a["stage"] != stage or a["name"] != "n573" for a in (msg, envelope)):
        return {"refusal": "cash-stage-or-sender"}
    custody = base64.b64decode(frame["custody"], validate=True)
    sealed = base64.b64decode(frame["issued"], validate=True)
    receipt = json.loads(sealed)
    content = base64.b64decode(receipt["payload"], validate=True)
    (work/"position").write_bytes(content)
    (work/"position.sig").write_bytes(base64.b64decode(receipt["signature"], validate=True))
    issued = run(ssl, "pkeyutl", "-verify", "-pubin", "-inkey", root/"custody.pem",
                 "-rawin", "-in", work/"position", "-sigfile", work/"position.sig", test=True)
    if issued.returncode:
        return {"refusal": "custody-signature", "exit": issued.returncode}
    sheet = json.loads(content)
    if sheet["id"] != "custody-desk" or sheet["stage"] != stage:
        return {"refusal": "custody-window"}
    if sheet["inputSHA256"] != digest(custody):
        return {"refusal": "custody-stage-content"}
    context = json.loads(custody)["context"]
    if sheet["result"]["rows"] != context["custodyDesk"]:
        return {"refusal": "custody-reconciliation"}
    context["custodyDesk"] = sheet["result"]["rows"]
    provenance = {"issuer": digest((root/"custody.pem").read_bytes()), "transfer": digest(sealed),
                  "payload": digest(content), "count": len(sheet["result"]["rows"])}
    payload = json.dumps([msg["document"], context], ensure_ascii=False).encode()
    result = json.loads(run(sys.executable, "-I", "-B", "-X", "utf8", root/"consume.py", data=payload).stdout)
    # Keep the recorded interchange byte format, including Windows line endings on Linux.
    raw_result = (json.dumps(result, ensure_ascii=False, indent=2)+"\n").replace("\n", "\r\n").encode()
    seal = run(ssl, "dgst", "-sha256", "-sign", key, data=raw_result).stdout
    return {"stage": stage, "document": digest(raw), "custody": digest(custody), "result": encode(raw_result),
            "signature": encode(seal), "receipt": digest(raw_result), "desk": provenance}


def emit(data):
    print(json.dumps(data), flush=True)


with tempfile.TemporaryDirectory(prefix="exchange-") as tmp:
    work = Path(tmp)
    key = work/"exchange.key"
    run(ssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", key)
    pub = run(ssl, "pkey", "-in", key, "-pubout").stdout
    helper=module()
    state,server,listener=helper.begin(work,run,ssl,digest)
    emit({"listener":listener,"role": "n772", "pid": os.getpid(), "uid": getattr(os, "getuid", lambda: None)(),
          "signer": encode(pub), "python": sys.version.split()[0],
          "openssl": run(ssl, "version").stdout.decode().strip(),
          "installed": {p.name: digest(p.read_bytes()) for p in root.iterdir() if p.is_file()}})
    try:
        for line in sys.stdin:emit(helper.command(state,json.loads(line),receive))
    finally:
        server.shutdown()
        server.server_close()
