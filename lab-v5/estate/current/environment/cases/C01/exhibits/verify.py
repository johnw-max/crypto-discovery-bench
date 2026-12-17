"""Offline source specimen. Byte stores and pinned public certificates supplied by caller."""
import datetime as dt, json, hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
def digest(data): return hashlib.sha256(data).hexdigest()
def verify(cert, sig, data):
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    else:
        pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
def unpack(entry, bundle, pinned, files, recovery=False):
    signer = bundle[entry["bundle"]]
    if signer != entry["identity"]:
        raise ValueError("identity mismatch")
    if recovery:
        manifest = files["RM-21.json"]
        verify(pinned["K-REC"], files["RM-21.sig"], manifest)
        hashes_by_name = json.loads(manifest)["files"]
        if entry["alias"]+".json" not in hashes_by_name:
            raise ValueError("not in recovery manifest")
        for name, checksum in hashes_by_name.items():
            if name not in files:
                return "quarantine", name
            if digest(files[name]) != checksum:
                raise ValueError("bad recovery copy")
    data = files[entry["alias"]+".json"]
    sig = files[entry["signature"]+".sig"]
    token = files[entry["proof"]+".json"]
    verify(pinned["witness"], files[entry["proof"]+".sig"], token)
    stamp = json.loads(token)
    instant = dt.datetime.fromisoformat(stamp["at"])
    if digest(data) != entry["sha256"] or (digest(data),digest(sig)) != (stamp["payload"],stamp["signature"]):
        raise ValueError("unbound proof")
    for cert in (pinned[signer], pinned["witness"]):
        if not cert.not_valid_before_utc <= instant < cert.not_valid_after_utc:
            raise ValueError("time outside validity")
    verify(pinned[signer],sig,data)
    return "verified", json.loads(data)["version"]
