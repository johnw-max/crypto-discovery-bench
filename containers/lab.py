"""Shared source, image and local-engine helpers."""
from __future__ import annotations

import base64

import hashlib

import io

import json

import os

from pathlib import Path

import re

import shutil

import subprocess

import sys

import tarfile

import time

KIT = Path(__file__).resolve().parent

LABEL = "org.fixture.linux-run"

TAG = re.compile(r"[FCTMHPRL]0[1-4]")

DIGEST = re.compile(r"[a-f0-9]{64}")

RESOURCE = re.compile(r"fixture-[a-f0-9]{16}")

ROLES = ("publisher", "receiver", "relay")

MAX_DOC = 768 * 1024

def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def read_json(path):
    return json.loads(path.read_bytes())


def record(path, data):
    neighbor = path.with_suffix(".tmp")
    neighbor.write_bytes(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True).encode() + b"\n")
    neighbor.replace(path)


def source_manifest(root):
    candidate = root / "manifest.json"
    raw = read_json(candidate if candidate.is_file() else root / "pins.json")
    mapping = raw.get("files", raw)
    require(isinstance(mapping, dict), "missing source file pins")
    return {name: (entry.get("sha256") if isinstance(entry, dict) else entry) for name, entry in mapping.items()}


def checked_file(base, name, manifest, limit=MAX_DOC):
    path = base.joinpath(*name.split("/"))
    check = path.resolve(strict=True)
    require(check.is_relative_to(base) and not path.is_symlink() and check.is_file(), f"unsafe source {name}")
    require(check.stat().st_size <= limit, f"source file too large {name}")
    raw = check.read_bytes()
    require(sha(raw) == manifest.get(name), f"source digest mismatch {name}")
    return raw


def endpoint_identity(node, dns, port):
    """Original sealed business locator, independent of current connect address and port."""
    require(isinstance(node, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", node)
            and isinstance(dns, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,90}\.test", dns)
            and type(port) is int and 1 <= port <= 65535, "invalid source endpoint identity")
    return {"node": node, "dns": dns, "port": port}


def validate_endpoint_identity(value):
    require(isinstance(value, dict) and set(value) == {"node", "dns", "port"},
            "invalid source endpoint identity fields")
    return endpoint_identity(value["node"], value["dns"], value["port"])


def profile(description, role):
    values = {name: description[name] for name in ("issuer", "kid", "leaf", "alg")}
    require(values["alg"] in ("RSA", "EC") and all(
        isinstance(values[key], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", values[key])
        for key in ("issuer", "kid", "leaf")
    ), "unsupported source credential profile")
    return {"role": role, **values}


def source_case(estate, observed, tag):
    require(TAG.fullmatch(tag), "unknown institution")
    estate, observed = estate.resolve(strict=True), observed.resolve(strict=True)
    manifest = source_manifest(estate)
    prefix = f"institutions/{tag}/"
    plant = json.loads(checked_file(estate, prefix + "plant.json", manifest))
    flow = json.loads(checked_file(estate, prefix + "flow.json", manifest))
    index = checked_file(estate, prefix + "main.go", manifest)
    case_root = (observed / tag).resolve(strict=True)
    require(case_root.parent == observed, "case source escaped input root")
    seals = read_json(case_root / "files.json")
    mode = flow["mode"]
    require(mode in ("file", "tls") and len(flow["steps"]) == len(plant["history"]) == 2, "unsupported flow")
    demand_relay = mode == "tls" and any(state["via"] for state in plant["history"])
    package = {
        "schema": 1, "case": tag, "transport": mode, "sourceSHA256": sha(index),
        "participants": {
            "publisher": {"sourceRole": flow["sender"], "label": flow["from"]},
            "receiver": {"sourceRole": flow["receiver"], "label": flow["to"], "utility": plant["utility"]},
            **({"relay": {"label": "Isolated handoff relay"}} if demand_relay else {}),
        },
        "localFixture": {"service": plant["service"], "backend": plant["backend"], "archive": plant["archive"]},
        "rounds": [],
    }
    docs = []
    for stage, state in enumerate(plant["history"], 1):
        raw = checked_file(case_root, f"round-{stage}/exchange/document.json", seals)
        envelope = json.loads(raw)
        require(set(envelope) == {"name", "stage", "document"} and envelope["name"] == flow["sender"] and
                type(envelope["stage"]) is int and envelope["stage"] == stage and type(envelope["document"]) is dict,
                "sealed document has wrong envelope")
        profiles = []
        route = "file"
        if mode == "tls":
            profiles.append(profile(state["credentials"]["dispatch"], "publisher"))
            route = "publisher"
            # A TLS listener can be available even when business forwarding is disabled.
            if demand_relay:
                profiles.append(profile(state["credentials"]["handoff"], "relay"))
            if state["via"]:
                route = "relay"
        docs.append(raw)
        package["rounds"].append({"stage": stage, "sha256": sha(raw), "length": len(raw),
                                  "destination": route, "profiles": profiles})
    return package, index, docs


def go_build(go, source, out, scratch, target=None):
    env = {key: value for key, value in os.environ.items() if key not in {"GOOS", "GOARCH"}}
    env.update(GOENV="off", GOWORK="off", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local",
               CGO_ENABLED="0", GOFLAGS="", GOCACHE=str(scratch / "cache"), GOTMPDIR=str(scratch),
               GOPATH=str(scratch / "gopath"), GOMODCACHE=str(scratch / "mod"), GOMAXPROCS="2")
    if target is not None:
        env.update(GOOS="linux", GOARCH=target)
    result = subprocess.run(
        [go, "build", "-trimpath", "-buildvcs=false", "-p=2", "-ldflags=-s -w", "-o", out, source],
        # Cold offline compilation time varies substantially by host; allow cancellation
        # rather than treating a fixed wall-clock budget as a build failure.
        input=b"", env=env, capture_output=True, check=False,
    )
    require(result.returncode == 0, f"local build failed for {source.name}: {result.stderr.decode(errors='replace')}")
    return out.read_bytes()


def build(go, source, out, architecture, scratch):
    binary = go_build(go, source, out, scratch, target=architecture)
    require(binary[:4] == bytes([127, 69, 76, 70]) and binary[4:6] == bytes([2, 1]), "unexpected ELF class")
    require(int.from_bytes(binary[18:20], "little") == {"amd64": 62, "arm64": 183}[architecture], "wrong ELF target")
    return binary


def tar(rootfs, files):
    with tarfile.open(rootfs, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for directory in ("work", "etc"):
            node = tarfile.TarInfo(directory)
            node.type, node.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(node)
        for name, raw in sorted(files.items()):
            node = tarfile.TarInfo(name)
            node.mode = 0o555 if name in ("lab", "index", "estate", "site", "graph") else 0o444
            node.size = len(raw)
            archive.addfile(node, io.BytesIO(raw))
    return sha(rootfs.read_bytes())


def distinct_destination(output, inputs):
    candidate = output.resolve()
    check_root = KIT / "checks"
    for path in inputs:
        protected = path.resolve()
        evaluation = (protected == KIT and check_root.resolve() == check_root and
                      candidate != check_root and candidate.is_relative_to(check_root))
        if not evaluation:
            require(not candidate.is_relative_to(protected), "output must be outside source, observations and kit")
    require(not candidate.exists(), "output already exists")
    return candidate


def archive_matches(path, digest, entries):
    raw = path.read_bytes()
    require(sha(raw) == digest, "prepared image archive changed")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        files = [member.name for member in archive.getmembers() if member.isfile()]
        require(len(files) == len(set(files)) and set(files) == set(entries).union({"etc/passwd", "etc/group"}),
                "unexpected prepared image files")
        require(all(member.name in set(files).union({"work", "etc"}) and
                    (member.isfile() or member.isdir()) for member in archive.getmembers()),
                "unexpected archive link or directory")
        for name, expected in entries.items():
            extracted = archive.extractfile(name)
            require(extracted is not None and sha(extracted.read()) == expected, f"ELF changed: {name}")


def prepared(path):
    plan = read_json(path / "plan.json")
    require(plan["schema"] == 1 and TAG.fullmatch(plan["case"]) and plan["arch"] in ("amd64", "arm64"),
            "bad fixture plan")
    participants = plan["participants"]
    require(set(participants).issubset(ROLES) and {"publisher", "receiver"}.issubset(participants),
            "unexpected participant set")
    require(len(plan["rounds"]) == 2 and plan["transport"] in ("tls", "file"), "unsupported plan")
    docs = []
    for stage, round_plan in enumerate(plan["rounds"], 1):
        raw = (path / f"round-{stage}.json").read_bytes()
        packet = json.loads(raw)
        route = round_plan["destination"]
        require(round_plan["stage"] == stage and len(raw) == round_plan["length"] <= MAX_DOC and
                sha(raw) == round_plan["sha256"] and packet["stage"] == stage and
                packet["name"] == participants["publisher"]["sourceRole"], "prepared document mismatch")
        roles = [item["role"] for item in round_plan["profiles"]]
        require((plan["transport"], route, roles) in (
            ("file", "file", []), ("tls", "publisher", ["publisher"]),
            ("tls", "publisher", ["publisher", "relay"]), ("tls", "relay", ["publisher", "relay"])
        ) and ("relay" not in roles or "relay" in participants), "prepared topology mismatch")
        for item in round_plan["profiles"]:
            profile(item, item["role"])
            if "sourceEndpoint" in item:
                identity = validate_endpoint_identity(item["sourceEndpoint"])
                source_role = "publisher" if item["role"] == "publisher" else "receiver"
                require(identity["node"] == participants[source_role]["sourceRole"],
                        "handoff source identity differs from participant")
        docs.append(raw)
    extra = plan["runnerBins"]
    require(("estate" in extra and set(extra) <= {"estate", "site", "graph"}) and all(DIGEST.fullmatch(x) for x in extra.values()),
            "unexpected portable runtime")
    archive_matches(path / "role.tar", plan["runtimeTarSHA256"], {"lab": plan["roleELFSHA256"], **extra})
    archive_matches(path / "receiver.tar", plan["receiverTarSHA256"],
                    {"lab": plan["roleELFSHA256"], "index": plan["elfSHA256"], **extra})
    return plan, docs


class Engine:
    def __init__(self, cli, context):
        self.cli = shutil.which(cli)
        require(self.cli, "Docker CLI not found; preparation remains offline")
        require(re.fullmatch(r"[A-Za-z0-9_.-]+", context), "invalid Docker context name")
        self.context = context
        self.env = {key: value for key, value in os.environ.items()
                    if key not in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")}
        values = json.loads(self.call("context", "inspect", context, scoped=False))
        endpoint = values[0]["Endpoints"]["docker"]["Host"]
        require(endpoint.startswith("unix:///") or endpoint in (
            "npipe:////./pipe/docker_engine", "npipe:////./pipe/dockerDesktopLinuxEngine",
        ), "Docker context is not a local Unix socket or local Desktop named pipe")
        require(json.loads(self.call("info", "--format", "{{json .OSType}}")) == "linux", "Linux engine required")

    def call(self, *args, raw=None, optional=False, scoped=True):
        prefix = [self.cli] + (["--context", self.context] if scoped else [])
        process = subprocess.run(prefix + list(map(str, args)), input=raw, capture_output=True, env=self.env,
                                 timeout=120, check=False)
        if process.returncode:
            detail = process.stderr.decode(errors="replace").strip()[:600]
            if optional:
                if len(args) != 3 or args[1] != "inspect":
                    return None
                kind, _, subject = args
                # Do not treat daemon errors or transport failures as proof of cleanup.
                expected = {f"No such {kind}: {subject}", f"{kind} {subject} not found",
                            f"No such object: {subject}"}
                message = detail.removeprefix("Error response from daemon: ").removeprefix("Error: ")
                if message in expected:
                    return None
            raise ValueError(f"Docker {args[0]} failed: {detail}")
        return process.stdout

    def role(self, container, *action, raw=None, detached=False, optional=False):
        flag = "-d" if detached else "-i"
        return self.call("exec", flag, container, "/lab", *action, raw=raw, optional=optional)

    def info(self, kind, name, optional=False):
        raw = self.call(kind, "inspect", name, optional=optional)
        return json.loads(raw)[0] if raw is not None else None


def resource(state, role):
    return f'{state["prefix"]}-{role}'


def hostname(state, role):
    source = state.get("nativeHosts", {}).get(role)
    if source is None or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", source):
        return None
    # A physical hostname may also be another container's transport alias.
    # Keep the logical route unique without changing the original host record.
    reserved = set(state["roles"]) | set(state["estateRoles"])
    if source != role and source in reserved:
        taken = reserved | set(state["nativeHosts"].values())
        for i in range(len(taken) + 1):
            candidate = "physical-" + hashlib.sha256((role + ":" + source + ":" + str(i)).encode()).hexdigest()[:20]
            if candidate not in taken:
                return candidate
        raise ValueError("no unique source alias")
    return source


def flags(prefix, network, role, *, hostname=None):
    result = [
        "--name", f"{prefix}-{role}", "--network", network, "--user", "65532:65532",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--read-only",
        "--pids-limit", "64", "--memory", "96m", "--memory-swap", "96m", "--cpus", "1",
        "--tmpfs", "/work:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid=65532,gid=65532",
        "--pull", "never", "--label", f"{LABEL}={prefix}", "--label", f"org.fixture.role={role}",
        "--no-healthcheck", "--entrypoint", "/lab",
    ]
    if network != "none":
        result[4:4] = ["--network-alias", role]
        if hostname is not None:
            result[4:4] = ["--hostname", hostname]
            if hostname != role:
                result[4:4] = ["--network-alias", hostname]
    return result


def inspect_role(engine, state, role, network, image):
    name = resource(state, role)
    info = engine.info("container", name)
    host = info["HostConfig"]
    config = info["Config"]
    networks = info["NetworkSettings"]["Networks"]
    require(info["Image"] == image and config["Labels"].get(LABEL) == state["prefix"] and
            config["User"] == "65532:65532" and host["ReadonlyRootfs"] and not host["Privileged"] and
            not host.get("PortBindings") and not host.get("Binds") and host.get("CapDrop") == ["ALL"] and
            "no-new-privileges=true" in host["SecurityOpt"], "container topology or permissions changed")
    require(host["NetworkMode"] == network and set(networks) == {network}, "container joined wrong network")
    native = hostname(state, role)
    if native is not None and network != "none":
        require(config["Hostname"] == native and {native, role} <= set(networks[network].get("Aliases") or []),
                "source hostname is not bound to the isolated container")
    return {"hostname": config["Hostname"], "sourceHostname": state.get("nativeHosts", {}).get(role) if native else None, "id": info["Id"], "sandbox": info["NetworkSettings"].get("SandboxID"), "user": config["User"],
            "network": network, "image": info["Image"], "hostPID": info["State"]["Pid"],
            "publishedPorts": 0, "privileged": False, "readOnlyRoot": True}


def detached(engine, name, stage):
    engine.role(name, "serve", stage, detached=True)


def wait_ready(engine, receiver, config):
    for _ in range(12):
        value = engine.role(receiver, "probe", config["stage"], raw=dump(config), optional=True)
        if value is not None:
            return json.loads(value)
        time.sleep(0.2)
    raise ValueError("local verified TLS endpoint did not become ready")


def public_tls(material):
    return {key: material[key] for key in ("ca", "leafSHA256", "serverName") if key in material}


def validate_result(data, stage, planned, elf):
    require(data["round"] == stage and data["documentSHA256"] == planned["sha256"] and
            data["elfSHA256"] == elf and data["signatureVerified"] is True and
            type(data["index"]) is dict and data["transport"]["bodySHA256"] == planned["sha256"],
            "received content or binary was not verified")

