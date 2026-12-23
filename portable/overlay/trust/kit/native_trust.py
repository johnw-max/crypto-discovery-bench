"""Create portable public trust observations and privately verify their relations."""

import base64
import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess

from .profiles import PROFILES, layout
from .public_formats import certificate_info, pem_certificates, pkcs12_public_certificates, require, sha, ssh_info


KIT = Path(__file__).resolve().parent
PROGRAM = "public-material.elf"
MOUNT = "trust-evidence"
HSM_FIELDS = ("Device", "Key ID", "Algorithm", "Key length", "Use", "Caller hosts", "Public key fingerprint")


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def safe_path(path):
    result = Path(os.path.abspath(path))
    require(result == result.resolve(), "trust path traverses a redirected location")
    return result


def read_regular(path):
    require(path.is_file() and not path.is_symlink() and path.resolve(strict=True) == path,
            "unexpected trust artifact location")
    require(0 < path.stat().st_size < 1 << 20, "unexpected trust artifact size")
    return path.read_bytes()


def snapshot(data):
    return {"sha256": sha(data), "size": len(data)}


def _tool(local_tools, key):
    path = Path(local_tools[key])
    require(path.is_absolute() and path.is_file(), "invalid approved tool")
    return str(path.resolve(strict=True))


def _call(args, cwd, *, data=None, env=None, codes=(0,)):
    result = subprocess.run(args, cwd=cwd, input=data, env=env, capture_output=True, timeout=60)
    if result.returncode not in codes:
        raise ValueError(f"{Path(args[0]).name} exited {result.returncode}: {result.stderr.decode(errors='replace')}")
    return result


def build(local_tools, fresh_private_build_dir):
    require(os.name == "posix", "Linux native trust verification requires POSIX")
    go = _tool(local_tools, "go")
    openssl = _tool(local_tools, "openssl")
    root = safe_path(fresh_private_build_dir)
    root.mkdir(parents=True, exist_ok=False)
    paths = {key: root / value for key, value in {
        "GOCACHE": "cache", "GOPATH": "packages", "GOTMPDIR": "gotmp", "TEMP": "temp", "TMP": "temp",
    }.items()}
    paths["GOCACHE"] = root.parent / "build"
    for directory in set(paths.values()):
        directory.mkdir(exist_ok=True)
    env = dict(os.environ)
    for key in ("GOFLAGS", "GO111MODULE", "GOROOT", "GOMODCACHE", "GODEBUG", "GOOS", "GOARCH"):
        env.pop(key, None)
    env.update({key: str(value) for key, value in paths.items()})
    env.update(GOOS="linux", GOARCH="amd64", GOENV="off", GOWORK="off", GOPROXY="off", GOSUMDB="off",
               GOTOOLCHAIN="local", CGO_ENABLED="0", GOMAXPROCS="2", GOFLAGS="-p=2")
    name = "public_material.go"
    source = (KIT / name).read_bytes()
    (root / name).write_bytes(source)
    versions = {
        "go": _call([go, "version"], root, env=env).stdout.decode().strip(),
        "openssl": _call([openssl, "version"], root, env=env).stdout.decode().strip(),
    }
    _call([go, "build", "-trimpath", "-buildvcs=false", "-o", PROGRAM, name], root, env=env)
    binary = root / PROGRAM
    require(binary.is_file() and binary.resolve() == binary and binary.read_bytes()[:4] == b"\x7fELF",
            "missing private executable")
    descriptor = {"root": str(root), "openssl": openssl, "versions": versions, "binary": sha(binary.read_bytes()),
                  "source": sha(source)}
    (root / "build.json").write_bytes(canonical(descriptor))
    return descriptor


def _roles(roles):
    require(set(roles) <= {"publisher", "receiver", "observer"} and roles.get("publisher") and roles.get("receiver"),
            "publisher and receiver are required")
    mapped = {}
    for key, value in roles.items():
        if value is None and key == "observer":
            continue
        require(isinstance(value, dict) and set(value) >= {"host", "role"}, "invalid role description")
        host, role = value["host"], value["role"]
        require(isinstance(host, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", host) and
                not host.endswith(".") and not re.fullmatch(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", host),
                "invalid role host component")
        require(isinstance(role, str) and 0 < len(role) <= 160 and not any(ord(c) < 32 for c in role),
                "invalid role label")
        mapped[key] = {"host": host, "role": role}
    require(mapped["publisher"]["host"].lower() != mapped["receiver"]["host"].lower(),
            "publisher and receiver must use distinct collection scopes")
    return mapped


def _locations(tag, roles, stage):
    profile = PROFILES[tag]
    publisher = roles["publisher"]["host"]
    receiver = roles["receiver"]["host"]
    observer = roles.get("observer", roles["receiver"])["host"]
    result = {
        "leaf_pem": f"{publisher}/{MOUNT}/{profile.artifact}.pem",
        "leaf_der": f"{receiver}/{MOUNT}/presented.der",
        "leaf_ssh": f"{publisher}/{MOUNT}/host-identity.pub",
        "neighbor_ssh": f"{observer}/{MOUNT}/peer-identity.pub",
        "hardware_certificate": f"{observer}/{MOUNT}/key-register.der",
        "root_pem": f"{receiver}/{MOUNT}/trusted-roots.pem",
        "pfx": f"{receiver}/{MOUNT}/trust-bundle.p12",
        "inventory": f"{receiver}/{MOUNT}/hsm-inventory.csv",
        "observations": f"{publisher}/{MOUNT}/hsm-observations.csv",
    }
    if layout(profile, stage)[3] is not None:
        result["ssh_pin"] = f"{receiver}/{MOUNT}/known_hosts"
        result["ssh_pin_pub"] = f"{receiver}/{MOUNT}/pinned-peer.pub"
    return result


def _hardware(tag, stage, roles, leaf, anchor, device_cert):
    profile = PROFILES[tag]
    publisher = roles["publisher"]["host"]
    receiver = roles["receiver"]["host"]
    device = f"{tag.lower()}-{profile.artifact}-registry"
    def row(slot, material, usage, caller):
        return dict(zip(HSM_FIELDS, (device, slot, material["algorithm"], str(material["bits"]), usage,
                                     caller, material["spki"]), strict=True))
    rows = [
        row("service-origin", leaf, "TLS server", publisher),
        row("authority-register", anchor, "Certificate signing", receiver),
        row("reserve-register", device_cert, "Certificate signing", ""),
    ]
    observations = [dict(item) for item in rows]
    if profile.inventory.endswith("-" + str(stage)):
        changed = observations[0]
        if profile.inventory.startswith("unlisted-"):
            changed["Caller hosts"] = ""
        elif profile.inventory.startswith("length-"):
            changed["Key length"] = {"RSA": "4096", "EC": "384" if leaf["bits"] == 256 else "256",
                                     "Ed25519": "448"}[leaf["algorithm"]]
        else:
            changed["Caller hosts"] = receiver
    return rows, observations


def _csv(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=HSM_FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def _read_csv(data):
    reader = csv.DictReader(io.StringIO(data.decode(), newline=""))
    require(tuple(reader.fieldnames or ()) == HSM_FIELDS, "incorrect HSM columns")
    return list(reader)


def _put(tree, entry, content):
    path = safe_path(tree / entry)
    require(path.is_relative_to(tree), "trust artifact escaped source tree")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as file:
        file.write(content)


def _get(tree, entry):
    path = safe_path(tree / entry)
    require(path.is_relative_to(tree), "trust artifact escaped source tree")
    return read_regular(path)


def _inspect(tag, stage, roles, tree):
    paths = _locations(tag, roles, stage)
    files = {kind: _get(tree, entry) for kind, entry in paths.items()}
    leaf_der = files["leaf_der"]
    root_der, = pem_certificates(files["root_pem"])
    require(pem_certificates(files["leaf_pem"]) == [leaf_der], "PEM and DER identity differ")
    require(sorted(pkcs12_public_certificates(files["pfx"])) == sorted([leaf_der, root_der]),
            "PFX does not contain the matching public certificates")
    leaf, root = certificate_info(leaf_der), certificate_info(root_der)
    device_cert = certificate_info(files["hardware_certificate"])
    require(root["issuer"] == root["subject"] and device_cert["issuer"] == device_cert["subject"],
            "anchor register contains a non-root certificate")
    observed_ssh = ssh_info(files["leaf_ssh"])
    neighbor_ssh = ssh_info(files["neighbor_ssh"])
    pin = None
    if "ssh_pin" in files:
        pin = ssh_info(files["ssh_pin"], hostname=f"publisher.{tag.lower()}.trust.test")
        require(pin == ssh_info(files["ssh_pin_pub"]), "public SSH pin files disagree")
    hardware, observations = _hardware(tag, stage, roles, leaf, root, device_cert)
    require(_read_csv(files["inventory"]) == hardware and _read_csv(files["observations"]) == observations,
            "HSM export and independently read public material disagree")
    return {
        "files": {paths[key]: snapshot(value) for key, value in files.items()},
        "certificate": {"leaf": leaf, "anchor": root, "device_public_cert": device_cert,
                        "issuer_matches_anchor": leaf["issuer"] == root["subject"], "pfx_certificate_only": True},
        "ssh": {"publisher": observed_ssh, "neighbor": neighbor_ssh, "receiver_pin": pin,
                "pin_matches": None if pin is None else pin == observed_ssh,
                "neighbor_reuses_publisher": neighbor_ssh == observed_ssh},
        "hsm_rows": hardware, "hsm_observations": observations,
    }


def prepare(compiled, tag, roles, fresh_private_case_dir):
    require(tag in PROFILES, "unknown institution")
    mapped = _roles(roles)
    profile = PROFILES[tag]
    root = safe_path(compiled["root"])
    require(read_regular(root / "build.json") == canonical(compiled), "trust build descriptor drift")
    program = root / PROGRAM
    require(program.is_file() and program.resolve() == program and sha(program.read_bytes()) == compiled["binary"] and
            sha((KIT / "public_material.go").read_bytes()) == compiled["source"], "trust build artifact drift")
    tool = Path(compiled["openssl"])
    require(tool.is_absolute() and tool.name.lower() == "openssl" and tool.resolve(strict=True) == tool,
            "invalid approved certificate tool")
    case = safe_path(fresh_private_case_dir)
    case.mkdir(parents=True, exist_ok=False)
    request = {
        "Name": tag.lower(), "LeafKind": profile.kind, "PublisherRole": mapped["publisher"]["role"],
        "RootRole": mapped.get("observer", mapped["receiver"])["role"],
    }
    response = _call([str(program)], root, data=canonical(request))
    require(not response.stderr, "public material generator reported an error")
    material = json.loads(response.stdout)
    certs, ssh = material["certificates"], material["ssh"]
    stages = {}
    for stage in (1, 2):
        leaf_id, root_id, ssh_id, pinned_id, neighbor_id = layout(profile, stage)
        active, anchor, device_cert = (certs[key] for key in (leaf_id, root_id, "rootB"))
        leaf_der = base64.b64decode(active["der"], validate=True)
        public_root = anchor["pem"].encode()
        tree = case / f"round-{stage}"
        paths = _locations(tag, mapped, stage)
        inventory, observations = _hardware(tag, stage, mapped, active, anchor, device_cert)
        artifacts = {
            "leaf_der": leaf_der, "leaf_pem": active["pem"].encode(), "root_pem": public_root,
            "hardware_certificate": base64.b64decode(device_cert["der"], validate=True),
            "leaf_ssh": (ssh[ssh_id] + "\n").encode(),
            "neighbor_ssh": (ssh[neighbor_id] + "\n").encode(),
            "inventory": _csv(inventory), "observations": _csv(observations),
        }
        if pinned_id is not None:
            artifacts["ssh_pin"] = (f"publisher.{tag.lower()}.trust.test {ssh[pinned_id]}\n").encode()
            artifacts["ssh_pin_pub"] = (ssh[pinned_id] + "\n").encode()
        for key, content in artifacts.items():
            _put(tree, paths[key], content)
        _call([str(tool), "pkcs12", "-export", "-nokeys", "-nomac", "-certpbe", "NONE",
               "-passout", "pass:", "-out", str(tree / paths["pfx"])], tree,
              data=artifacts["leaf_pem"] + public_root)
        inspected = _inspect(tag, stage, mapped, tree)
        check = _call([str(tool), "verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                       "-trusted", str(tree / paths["root_pem"]), "-purpose", "sslserver",
                       "-verify_hostname", f"publisher.{tag.lower()}.trust.test", str(tree / paths["leaf_pem"])],
                      tree, codes=(0, 2))
        require((check.returncode == 0) == inspected["certificate"]["issuer_matches_anchor"],
                "independent OpenSSL chain result differs from read-only certificate evidence")
        _call([str(tool), "pkcs12", "-in", str(tree / paths["pfx"]), "-nokeys", "-passin", "pass:"], tree)
        stages[str(stage)] = {**inspected, "openssl_chain_status": check.returncode}
    prepared = {"root": str(case), "institution": tag, "roles": mapped, "rounds": stages,
                "tools": compiled["versions"], "prepared_at": datetime.now(timezone.utc).isoformat()}
    (case / "prepared.json").write_bytes(canonical(prepared))
    return prepared


def _bound(tag, stage, document_bytes, roles):
    require(tag in PROFILES and type(stage) is int and stage in (1, 2), "invalid trust handoff stage")
    require(isinstance(document_bytes, bytes) and 0 < len(document_bytes) < 1 << 20, "invalid handoff bytes")
    document = json.loads(document_bytes)
    require(set(document) == {"name", "stage", "document"} and type(document["stage"]) is int and
            document["stage"] == stage and isinstance(document["document"], dict) and
            document["name"] == roles["publisher"]["host"], "handoff sender or stage does not match trust roles")
    return sha(document_bytes)


def run_round(prepared, tag, stage, document_bytes, software_dir, *, handoff_at=None):
    roles = _roles(prepared["roles"])
    digest = _bound(tag, stage, document_bytes, roles)
    case = safe_path(prepared["root"])
    require(read_regular(case / "prepared.json") == canonical(prepared) and prepared["institution"] == tag,
            "prepared trust inventory drift")
    source = case / f"round-{stage}"
    mount = safe_path(software_dir)
    require(not mount.is_relative_to(case) and not case.is_relative_to(mount), "trust artifact mount overlaps private data")
    stage_receipt = prepared["rounds"][str(stage)]
    inspected = _inspect(tag, stage, roles, source)
    require(all(stage_receipt[key] == value for key, value in inspected.items()), "prepared artifact drift")
    existing = [entry for entry in inspected["files"] if (mount / entry).exists()]
    require(not existing or len(existing) == len(inspected["files"]), "trust asset mount partially occupied")
    if not existing:
        for entry in inspected["files"]:
            _put(mount, entry, _get(source, entry))
    require(_inspect(tag, stage, roles, mount) == inspected, "mounted trust artifact verification failed")
    return {"institution": tag, "stage": stage, "roles": roles, "document_sha256": digest, "handoff_at": handoff_at,
            "activity": PROFILES[tag].activity, "prepared_at": prepared["prepared_at"], "tools": prepared["tools"],
            **stage_receipt}


def verify_round(tag, stage, document_bytes, software_dir, receipt):
    roles = _roles(receipt["roles"])
    digest = _bound(tag, stage, document_bytes, roles)
    require(receipt["institution"] == tag and receipt["stage"] == stage and receipt["document_sha256"] == digest and
            receipt["activity"] == PROFILES[tag].activity, "trust handoff receipt binding mismatch")
    mount = safe_path(software_dir)
    inspected = _inspect(tag, stage, roles, mount)
    require(all(receipt[key] == value for key, value in inspected.items()), "trust artifact receipt differs from files")
    require(receipt["openssl_chain_status"] == (0 if inspected["certificate"]["issuer_matches_anchor"] else 2),
            "trust chain receipt differs from certificate material")
    folders = {str(Path(entry).parent) for entry in inspected["files"]}
    mounted = {str(path.relative_to(mount)).replace("\\", "/") for folder in folders for path in (mount / folder).iterdir()}
    require(mounted == set(inspected["files"]), "extra files in public trust mount")
    return {"artifacts_verified": len(mounted), "inventory_rows": len(inspected["hsm_rows"]),
            "observation_rows": len(inspected["hsm_observations"])}


def compare_rounds(first, second):
    """Return private cross-round relationships verified by the sealed public bytes."""
    require(first["institution"] == second["institution"] and first["roles"] == second["roles"] and
            (first["stage"], second["stage"]) == (1, 2), "unpaired trust observations")
    return {
        "ssh_key_rotated": first["ssh"]["publisher"] != second["ssh"]["publisher"],
        "receiver_pin": [first["ssh"]["pin_matches"], second["ssh"]["pin_matches"]],
        "ssh_reuse": [first["ssh"]["neighbor_reuses_publisher"], second["ssh"]["neighbor_reuses_publisher"]],
        "certificate_changed": first["certificate"]["leaf"]["sha256"] != second["certificate"]["leaf"]["sha256"],
        "certificate_key_changed": first["certificate"]["leaf"]["spki"] != second["certificate"]["leaf"]["spki"],
        "anchor_changed": first["certificate"]["anchor"]["sha256"] != second["certificate"]["anchor"]["sha256"],
        "chain_validation": [first["openssl_chain_status"], second["openssl_chain_status"]],
        "catalogue_source_differences": [
            sum(a != b for a, b in zip(receipt["hsm_rows"], receipt["hsm_observations"], strict=True))
            for receipt in (first, second)
        ],
    }
