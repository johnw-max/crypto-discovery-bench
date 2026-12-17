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
                  "EC384": ["EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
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

