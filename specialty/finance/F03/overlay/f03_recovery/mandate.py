"""Isolated synthetic mandate role. It checks authority to submit, not settlement."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


class Refused(ValueError):
    pass


def open_signed(path,key,openssl,work):
    envelope=json.loads(path.read_bytes())
    payload=base64.b64decode(envelope["payload"],validate=True)
    signature=base64.b64decode(envelope["signature"],validate=True)
    with tempfile.TemporaryDirectory(prefix="mandate-check-",dir=work) as folder:
        local=Path(folder)
        (local/"request").write_bytes(payload)
        (local/"signature").write_bytes(signature)
        verification=subprocess.run([openssl,"pkeyutl","-verify","-pubin","-inkey",key,"-rawin",
             "-in",local/"request","-sigfile",local/"signature"],check=False,timeout=10,capture_output=True)
    if verification.returncode!=0:raise Refused("signature does not match the enrolled role")
    return json.loads(payload)


def validate(stage,custody,custody_key,instruction,mandate_key,openssl,work):
    holds=open_signed(custody,custody_key,openssl,work)
    data=open_signed(instruction,mandate_key,openssl,work)
    if holds["id"]!="custody-desk" or holds["stage"]!=stage or data["stage"]!=stage:
        raise Refused("checkpoint differs")
    if data["purpose"]!="settlement-submission":
        raise Refused("purpose does not allow submission")
    orders=holds["result"]["rows"]
    candidates=[row for row in orders if (row["order"],row["environment"])==(data["order"],data["environment"])]
    if len(candidates)!=1:raise Refused("no unique custody authorization for order and environment")
    row=candidates[0]
    if any(row[field]!=data[field] for field in ("day","currency","account","units","amount")):
        raise Refused("mandate differs from signed custody terms")
    if hashlib.sha256(custody.read_bytes()).hexdigest()!=data["custody_sha"]:
        raise Refused("mandate references different custody bytes")
    return {"stage":stage,"order":data["order"],"environment":data["environment"],"outcome":"submission-authorized",
            "signed_custody_sha":data["custody_sha"],"instruction_sha":hashlib.sha256(instruction.read_bytes()).hexdigest()}


if __name__=="__main__":
    try:
        _, number, report, report_key, instruction, member_key, tool=sys.argv
        result=validate(int(number),Path(report),Path(report_key),Path(instruction),Path(member_key),tool,Path.cwd())
    except Refused as error:
        print(str(error),file=sys.stderr)
        raise SystemExit(3)
    print(json.dumps(result))
