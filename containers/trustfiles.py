"""Read only published code and typed public identities from a sealed local build."""
import base64
from pathlib import Path
import re
import ssl

import lab


def entry(path, raw):
    return {"path": path, "sha256": lab.sha(raw), "data": base64.b64encode(raw).decode("ascii")}


def deploy(entries, root, manifest, pins, service_repositories):
    repositories = set()
    for key in sorted(manifest):
        if not key.startswith("repos/") or "/apps/" not in key:
            continue
        match = re.fullmatch(r"repos/([A-Za-z0-9_-]+)/apps/([A-Za-z0-9_-]+)/([A-Za-z0-9_./-]{1,160})", key)
        lab.require(match is not None, "unexpected source entry")
        node, name, file = match.groups()
        lab.require(node in entries and all(part not in ("", ".", "..") for part in file.split("/")), "source node missing")
        raw = lab.checked_file(root, key, manifest, 128 * 1024)
        if file == "go.mod":
            lab.require(raw.replace(b"\r\n", b"\n") == f"module {name}.test/records\ngo 1.26.0\n".encode(),
                        "unrecognized generated module descriptor")
        else:
            lab.require(Path(file).suffix in {".go", ".c", ".py", ".mjs", ".mts", ".json"}
                        and lab.sha(raw) in pins, "source outside published inventory")
        repositories.add((node, name))
        entries[node]["files"].append(entry(f"apps/{name}/{file}", raw))
    service_repositories = set(service_repositories)
    lab.require(service_repositories <= repositories and len(repositories - service_repositories) == 5,
                "published repository graph differs from observed repositories")
    for node, name in service_repositories:
        located = {item["path"] for item in entries[node]["files"] if item["path"].startswith(f"apps/{name}/")}
        lab.require(located == {f"apps/{name}/{name}.mjs", f"apps/{name}/worker.mjs"},
                    f"source repository for {node} is incomplete")
    return repositories


def typed(relative, raw, base, tag, expected):
    if relative == "archive/identity.pub":
        match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\s+([a-zA-Z0-9+/=\s]+)-----END PUBLIC KEY-----\s*", raw)
        lab.require(match and lab.sha(base64.b64decode(b"".join(match[1].split()), validate=True)) in expected["archive"],
                    "public key does not match a preregistered identity")
    elif relative == "archive/identity.der":
        lab.require(lab.sha(raw) in expected["archive"], "archive key pin mismatch")
    elif relative in {"trust-evidence/presented.der", "trust-evidence/key-register.der"}:
        name = "leaf" if relative.endswith("presented.der") else "device_public_cert"
        lab.require(lab.sha(raw) == expected["certificate"][name]["sha256"], "unrecognized DER")
        # The TLS library must accept this as a certificate, not a private object.
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=raw)
    elif relative in {"trust-evidence/host-identity.pub", "trust-evidence/pinned-peer.pub",
                      "trust-evidence/peer-identity.pub", "trust-evidence/known_hosts"}:
        fields = raw.decode("ascii").split()
        if relative.endswith("/known_hosts"):
            lab.require(fields and fields.pop(0) == f"publisher.{tag.lower()}.trust.test", "foreign SSH pin")
        lab.require(len(fields) == 2 and fields[0] in ("ssh-ed25519", "ecdsa-sha2-nistp256"), "unexpected SSH format")
        wire = base64.b64decode(fields[1], validate=True)
        key_type = fields[0].encode("ascii")
        prefix = len(key_type).to_bytes(4, "big") + key_type
        size = 32 if fields[0] == "ssh-ed25519" else 65
        if size == 65:
            prefix += b"\0\0\0\x08nistp256"
        prefix += size.to_bytes(4, "big")
        lab.require(len(wire) == len(prefix) + size and wire.startswith(prefix)
                    and (size != 65 or wire[-65] == 4), "invalid SSH key")
    elif base == "files.available":
        lab.require(raw.strip() == b"inventory at effective date", "unrecognized offline marker")
    else:
        return False
    return True


def compare(nodes):
    entries = {}
    for node in nodes:
        for role, val in node.get("identity", {}).items():
            lab.require(role not in entries, "duplicate source of trust evidence")
            entries[role] = val
    lab.require({"leaf", "presented", "anchor", "registry", "publisher", "neighbor", "chain"} <= entries.keys(),
                "missing trust evidence")
    lab.require(entries["leaf"] == entries["presented"], "PEM and DER leaf disagree")
    lab.require(("pin" in entries) == ("known" in entries) and entries.get("pin") == entries.get("known"),
                "SSH reference views disagree")
    return {"issuerSignature": entries["chain"] == "verified",
            "receiverPin": entries["pin"] == entries["publisher"] if "pin" in entries else None,
            "neighborKeyReuse": entries["publisher"] == entries["neighbor"],
            "matchesRegister": entries["registry"] == entries["anchor"]}
