"""Synthetic insurance payout and archival readback for F04."""
import base64
import csv
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

DIR = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_bytes())


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(path):
    return {p.relative_to(path).as_posix(): digest(p) for p in sorted(path.rglob("*")) if p.is_file()}


class Payout:
    def __init__(self, node, ssl, roles, evidence_root, control):
        self.node = node
        self.ssl = ssl
        self.roles = roles
        self.root = evidence_root
        self.control = control
        self.actions = []
        control.mkdir()
        for role, module, application in [
            ("n379", "payout-instruction.mjs", "payout-instruction"),
            ("n381", "archival-receipt.mjs", "archival-receipt"),
        ]:
            repo = self.root / "repos" / role / "apps" / application
            repo.mkdir(parents=True)
            shutil.copyfile(DIR / module, repo / module)
        self.pay = self.roles["n379"] / "payout"
        self.pay.mkdir()
        self.archive = self.roles["n381"] / "case-archive"
        self.archive.mkdir()
        self.database = self.pay / "instructions.sqlite"
        self.initialized = False

    def process(self, title, args, cwd, status=0):
        with subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                output, error = child.communicate(timeout=20)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                raise
        require(child.returncode == status, f"{title}: {error.decode(errors='replace')}")
        self.actions.append({"operation": title, "pid": child.pid, "exit": child.returncode})
        return output, error

    def key(self, label, public):
        private = self.control / (label + ".private")
        self.process(f"generate {label}", [self.ssl, "genpkey", "-algorithm", "ED25519", "-out", private], self.control)
        self.process(f"export {label}", [self.ssl, "pkey", "-in", private, "-pubout", "-out", public], self.control)
        return private

    def sign(self, label, sign_key, source, sig):
        self.process(label, [self.ssl, "pkeyutl", "-sign", "-inkey", sign_key, "-rawin", "-in", source, "-out", sig], self.control)

    def grant(self, path, approval):
        statement = self.control / "approval-statement.json"
        signature = self.control / "approval-statement.sig"
        save(statement, approval)
        self.sign("sign approval", self.approval_private, statement, signature)
        save(path, {
            "payload": base64.b64encode(statement.read_bytes()).decode(),
            "signature": base64.b64encode(signature.read_bytes()).decode(),
        })

    def register(self, bank):
        cmdb = bank / "cmdb-export.csv"
        with cmdb.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            fields = reader.fieldnames
            records = list(reader)
        by_role = {"Payout Instructions": ("n379", "payout-instruction"), "Digital Archive": ("n381", "archival-receipt")}
        for name, (host, app) in by_role.items():
            rows = [r for r in records if r["Name"] == name]
            require(len(rows) == 1 and rows[0]["Hosts"] == host and not rows[0]["Repositories"], f"unexpected CMDB binding: {name}")
            rows[0]["Repositories"] = f"{host}:/apps/{app}"
        with cmdb.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fields)
            writer.writeheader()
            writer.writerows(records)

    def stage(self, n, out, stage_signer, claim_close):
        self.actions.clear()
        expected_pub = load(self.root / "role-identities.json")["signers"]["claim-close"]
        require(digest(stage_signer) == expected_pub, "claim-close key not registered")
        approver = self.pay / "claims-control.pem"
        archive_public = self.archive / "archive-receipt.pem"
        if not self.initialized:
            require(n == 1, "start with stage 1")
            self.approval_private = self.key("claims-control", approver)
            self.archive_private = self.key("archive-receipt", archive_public)
            self.initialized = True
        proof = self.pay / f"claim-close-{n}.json"
        shutil.copyfile(claim_close, proof)
        claim_key = self.pay / "claim-close.pem"
        require(not claim_key.exists() or digest(claim_key) == expected_pub, "claim key unexpectedly rotated")
        shutil.copyfile(stage_signer, claim_key)
        claim_digest = digest(proof)
        grant_data = {"purpose":"prepare-insurance-payout-instruction","stage":n,"claimDigest":claim_digest,
                      "claim":"112","profile":"Claims v1","reference":"INS-112-Q","amountMinor":450000,"currency":"CNY"}
        grant_path = self.pay / f"approval-{n}.json"
        self.grant(grant_path, grant_data)
        pay_script = self.root / "repos/n379/apps/payout-instruction/payout-instruction.mjs"

        def submit(label, claim, grant, reason=None):
            before = digest(self.database) if self.database.is_file() else None
            result, error = self.process(label, [
                self.node, "--disable-warning=ExperimentalWarning", pay_script, self.database,
                claim, claim_key, grant, approver, str(n)], self.roles["n379"], 3 if reason else 0)
            if reason is not None:
                result = json.loads(error)
                after = digest(self.database) if self.database.is_file() else None
                require(before == after and result["reason"] == reason, f"{label}: wrong reason or database changed")
                self.actions[-1].update({"reason":reason,"unchanged":True,"before":before,"after":after})
                return result
            return json.loads(result)

        if n == 1:
            decision = submit("refuse without matching claim", proof, grant_path, "claim_not_uniquely_proven")
        else:
            wrong = self.pay / "grant-other-purpose.json"
            self.grant(wrong, dict(grant_data,purpose="policy-issuance"))
            submit("reject signed but wrong purpose",proof,wrong,"approval_purpose")
            wrong = self.pay / "grant-other-caller.json"
            self.grant(wrong, dict(grant_data,claim="097",profile="Payment v2",reference="INS-097-Q"))
            submit("reject other caller document",proof,wrong,"claim_not_uniquely_proven")
            submit("reject stale signed grant",proof,self.pay/"approval-1.json","approval_stage_or_evidence")
            tampered = self.pay / "tampered-claim.json"
            envelope = load(proof)
            display = json.loads(base64.b64decode(envelope["payload"],validate=True))
            display["result"]["otherCallerCount"] = 0
            envelope["payload"] = base64.b64encode(json.dumps(display).encode()).decode()
            save(tampered, envelope)
            wrong = self.pay / "grant-tampered-evidence.json"
            self.grant(wrong,dict(grant_data,claimDigest=digest(tampered)))
            submit("reject altered claim-close bytes",tampered,wrong,"claim_signature")
            decision = submit("queue eligible insurance instruction", proof, grant_path)
            duplicate = submit("repeat identical instruction", proof, grant_path)
            require(duplicate["status"]=="idempotent" and duplicate["instructionId"]==decision["instructionId"], "duplicate decision")
            conflict = self.pay/"grant-changed-amount.json"
            self.grant(conflict,dict(grant_data,amountMinor=450001))
            submit("reject a second instruction for the same claim",proof,conflict,"conflicting_instruction")
        decision_path = self.pay / f"decision-{n}.json"
        save(decision_path, decision)
        archived = self.archive / f"receipt-{n}.json"
        detached = self.archive / f"receipt-{n}.sig"
        archive_source = self.root / "repos/n381/apps/archival-receipt/archival-receipt.mjs"
        received, _ = self.process("read durable queue and independently reconcile original documents", [
            self.node,"--disable-warning=ExperimentalWarning", archive_source, self.database,
            decision_path, proof, claim_key, grant_path, approver, str(n),
        ], self.roles["n381"])
        archive_receipt = json.loads(received)
        archived.write_bytes(received)
        self.sign("sign archival receipt", self.archive_private, archived, detached)
        self.process("read back archive receipt signature",[self.ssl,"pkeyutl","-verify","-pubin","-inkey",archive_public,
                     "-rawin","-in",archived,"-sigfile",detached],self.control)
        require(archive_receipt["claimDigest"]==claim_digest and not archive_receipt["paymentObserved"], "archive receipt scope")
        for host, dirs in [("n379",[self.pay]),("n381",[self.archive])]:
            for folder in dirs:
                shutil.copytree(folder,out/"nodes"/host/folder.name)
        record={"stage":n,"source_envelope":claim_digest,"decision":decision,"archive_receipt":archive_receipt,
                "sources":{p.relative_to(self.root).as_posix():digest(p) for p in (pay_script,archive_source)},
                "negative_controls":[event for event in self.actions if event["exit"]==3],"operations":self.actions.copy()}
        save(out/"technical/f04-payout-archive.json", record)
        return record

    def bind_native(self,n,out):
        self.stage(n,out,out/"nodes/svc-claim-close/unit/signer.pem",out/"transactions/claim-close.json")
        volume=load(out/"volumes.json")
        for host,path in [("n379","payout"),("n381","case-archive")]:
            volume["selected"].setdefault(host,[]).append(path)
            volume["retained"].setdefault(host,{})[path]=inventory(out/"nodes"/host/path)
        save(out/"volumes.json",volume)
        check=load(out/"technical/readback.json")
        check["selected"]=inventory(out/"nodes")
        save(out/"technical/readback.json",check)
