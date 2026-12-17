"""Fresh exercise keys, no key transport, no services. OpenSSL 3.5+ is supplied by the operator."""
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from operations import check, csv_rows, digest, safe, save


class Local:
    def __init__(self, program, scratch, output):
        self.program, self.scratch, self.out = program, scratch, output
        self.environment = {k: v for k, v in os.environ.items() if k.upper() in
                            {"WINDIR", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR"}}
        self.environment["OPENSSL_CONF"] = str(scratch / "openssl.cnf")
        (scratch / "openssl.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n", "ascii")
        self.version = self.call("version").decode().strip()
        check(re.match(r"^OpenSSL 3\.(?:[5-9]|\d\d)\.", self.version), "OpenSSL 3.5+ required")
        self.keys = {}
        self.serial = 0

    def call(self, *args, expected=0):
        result = subprocess.run([str(self.program), *args], executable=str(self.program), cwd=self.scratch,
                                stdin=subprocess.DEVNULL, env=self.environment,
                                capture_output=True, timeout=35)
        if result.returncode != expected:
            raise ValueError("OpenSSL operation failed: " + args[0] + " / " +
                             result.stderr.decode("utf8", "replace")[:150])
        return result.stdout

    def pair(self, label, algorithm):
        safe(label)
        params = {"RSA": ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                  "RSA3072": ["RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
                  "EC": ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                  "ML-DSA-65": ["ML-DSA-65"]}
        self.call("genpkey", "-algorithm", *params[algorithm], "-out", label + ".key")
        self.call("pkey", "-in", label + ".key", "-pubout", "-out", label + ".pub")
        fp = digest(self.call("pkey", "-in", label + ".key", "-pubout", "-outform", "DER"))
        self.keys[label] = dict(algorithm=algorithm, public_key_sha256=fp)

    def sign(self, label, payload, pss=False):
        (self.scratch / "message").write_bytes(payload)
        args = ["pkeyutl", "-rawin", "-in", "message"]
        if self.keys[label]["algorithm"] != "ML-DSA-65":
            args += ["-digest", "sha256"]
        if pss:
            args += ["-pkeyopt", "rsa_padding_mode:pss"]
        self.call(*args, "-sign", "-inkey", label + ".key", "-out", "signature")
        verify = [*args, "-verify", "-pubin", "-inkey", label + ".pub", "-sigfile", "signature"]
        self.call(*verify)
        self.serial += 1
        proof = self.out / "detached" / str(self.serial)
        proof.mkdir(parents=True)
        (proof / "message.bin").write_bytes(payload)
        shutil.copyfile(self.scratch / "signature", proof / "signature.bin")
        shutil.copyfile(self.scratch / (label + ".pub"), proof / "public.pem")
        (self.scratch / "message").write_bytes(payload + b" ")
        self.call(*verify, expected=1)
        return dict(label=label, message_sha256=digest(payload), pss=pss,
                    signature_sha256=digest((self.scratch / "signature").read_bytes()),
                    verified=True, different_message_rejected=True)

    def authority(self):
        self.call("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "issuer.key",
                  "-out", "issuer.pem", "-days", "4", "-sha256", "-subj", "/CN=Temporary Exercise Issuer",
                  "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    def certificate(self, label, purpose):
        dns = label.lower() + ".test"
        usage = "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + dns + "\n" if purpose == "server" else ""
        (self.scratch / "extensions").write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n" + usage, "ascii")
        self.call("req", "-new", "-key", label + ".key", "-subj", "/CN=" + dns,
                  "-out", "request.csr")
        self.call("x509", "-req", "-in", "request.csr", "-CA", "issuer.pem", "-CAkey", "issuer.key",
                  "-CAcreateserial", "-days", "3", "-sha256", "-extfile", "extensions", "-out", label + ".crt")
        args = ["-verify_hostname", dns, "-purpose", "sslserver"] if purpose == "server" else []
        self.call("verify", "-no-CApath", "-no-CAstore", "-CAfile", "issuer.pem", *args, label + ".crt")
        self.keys[label]["cert_sha256"] = digest(self.call("x509", "-in", label + ".crt", "-outform", "DER"))
        self.keys[label]["local_chain_valid"] = True

    def place(self, period, node, label):
        dst = self.out / "public" / safe(period) / safe(node)
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.scratch / (safe(label) + ".crt"), dst / (label + ".crt"))


def assays(c, inputs):
    layout = csv_rows(inputs / "file-layout.csv")
    for row in layout:
        label = row["label"]
        if label not in c.keys:
            c.pair(label, row["algorithm"])
            c.certificate(label, "document")
        check(c.keys[label]["algorithm"] == row["algorithm"], "incompatible key profile")
        c.place(row["round"], row["node"], label)
    signed = []
    for row in csv_rows(inputs / "reports.csv"):
        msg = (c.out / "reports" / (safe(row["batch"]) + ".json")).read_bytes()
        signed.append(c.sign(row["signer"], msg))
    signed.append(c.sign("K-A1", b"exercise legacy D191", True))
    for row in csv_rows(inputs / "stamps.csv"):
        if row["state"] == "registered":
            signed.append(c.sign(row["authority"], "|".join(row.values()).encode("utf8")))
    return signed


def file_set(c, mechanism, inputs, output):
    import mechanisms
    for row in csv_rows(inputs / "file-layout.csv"):
        label = row["label"]
        if label not in c.keys:
            c.pair(label, row["algorithm"])
            c.certificate(label, "server" if label.startswith("a") else "document")
        check(c.keys[label]["algorithm"] == row["algorithm"], "conflicting definition")
        c.place(row["round"], row["node"], label)
    return [c.sign(label, raw, label == "JV6") for label, raw in mechanisms.messages(mechanism, output)]


def verify_detached(program, mechanism, inputs, output, evidence):
    """Reverify the specific messages against fresh public files, with no issuer or private keys."""
    if mechanism == "receipts":
        expected = [(name, (output / "messages" / (name + ".json")).read_bytes())
                    for name in ("merchant", "wallet")]
    elif mechanism == "documents":
        expected = [("invoice", (output / "invoice.txt").read_bytes())]
    elif mechanism in ("handoff", "volumes"):
        import mechanisms
        expected = mechanisms.messages(mechanism, output)
    else:
        expected = [(x["signer"], (output / "reports" / (safe(x["batch"]) + ".json")).read_bytes())
                    for x in csv_rows(inputs / "reports.csv")]
        expected += [("K-A1", b"exercise legacy D191")]
        expected += [(x["authority"], "|".join(x.values()).encode("utf8"))
                     for x in csv_rows(inputs / "stamps.csv") if x["state"] == "registered"]
    with tempfile.TemporaryDirectory(prefix="verify-") as tmp:
        scratch = Path(tmp)
        c = Local(program, scratch, output)
        for i, ((name, content), row) in enumerate(zip(expected, evidence["signatures"], strict=True), 1):
            directory = output / "detached" / str(i)
            check(name == row["label"] and row["pss"] is (name in ("K-A1", "JV6")), "wrong signing identity")
            for f in ("public.pem", "message.bin", "signature.bin"):
                shutil.copyfile(directory / f, scratch / f)
            check((scratch / "message.bin").read_bytes() == content and digest(content) == row["message_sha256"], "wrong message")
            check(digest((scratch / "signature.bin").read_bytes()) == row["signature_sha256"], "signature bytes changed")
            fp = digest(c.call("pkey", "-pubin", "-in", "public.pem", "-pubout", "-outform", "DER"))
            check(fp == evidence["keys"][name]["public_key_sha256"], "public key mismatch")
            args = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "public.pem",
                    "-in", "message.bin", "-sigfile", "signature.bin"]
            if evidence["keys"][name]["algorithm"] != "ML-DSA-65":
                args.extend(["-digest", "sha256"])
            if row["pss"]:
                args.extend(["-pkeyopt", "rsa_padding_mode:pss"])
            c.call(*args)
        for file in (output / "public").rglob("*.crt"):
            shutil.copyfile(file, scratch / "leaf.crt")
            public = c.call("x509", "-in", "leaf.crt", "-pubkey", "-noout")
            (scratch / "key.pem").write_bytes(public)
            fp = digest(c.call("pkey", "-pubin", "-in", "key.pem", "-pubout", "-outform", "DER"))
            check(fp == evidence["keys"][file.stem]["public_key_sha256"], "certificate binding mismatch")
    return len(expected)
