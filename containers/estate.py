"""Read sealed node files and verify isolated runtime state."""
from __future__ import annotations

import base64

from collections import defaultdict

import io

import json

from pathlib import Path

import re

import ssl

import tarfile

import time

import lab
import trustfiles

NODE = re.compile(r"[A-Za-z0-9_.-]{1,64}")

ALIAS = re.compile(r"[A-Za-z0-9_.:-]{1,96}")

DNS = re.compile(r"[a-z0-9][a-z0-9.-]{0,90}\.test")

EXTRA = re.compile(r"(?:node|service)-[0-9]{2}")

PORT_START = 8501

PORT_LIMIT = 8599

TEXT = {".cfg", ".conf", ".csv", ".ini", ".json", ".toml", ".txt", ".xml", ".yaml", ".yml"}

PUBLIC = {".crt", ".pem"}

SIZE = 128 * 1024

PRIVATE = re.compile(rb"-----BEGIN [^-\r\n]*PRIVATE KEY-----", re.I)

PEM = re.compile(rb"-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY)-----\s+([A-Za-z0-9+/=\s]+?)"
                 rb"-----END \1-----")

NONPORTABLE = re.compile(rb"(?:[A-Za-z]:[\\/](?:Users|[A-Za-z0-9_.-]+)[\\/]|/home/[^/\s]+/)", re.I)

def public_only(raw):
    blocks = list(PEM.finditer(raw))
    if not blocks:
        return False
    remainder = PEM.sub(b"", raw)
    if remainder.strip():
        return False
    try:
        for block in blocks:
            content = re.sub(rb"\s+", b"", block.group(2))
            base64.b64decode(content, validate=True)
            if block.group(1) == b"CERTIFICATE":
                ssl.PEM_cert_to_DER_cert(block.group().decode("ascii"))
    except (ValueError, UnicodeError):
        return False
    return True


def inputs(case_root, source_plan, source_pins, service_graph=None):
    case_root = case_root.resolve(strict=True)
    manifest = lab.read_json(case_root / "files.json")
    phases = {}
    graph_repos = {(node["host"], node["id"]) for node in service_graph["nodes"]} if service_graph else set()
    material = defaultdict(dict)
    ports = defaultdict(set)
    for stage in (1, 2):
        scope = json.loads(lab.checked_file(case_root, f"round-{stage}/scope.json", manifest, 1 << 20))
        lab.require(scope["phase"] == stage, "sealed scope phase changed")
        host_names = set(scope["hosts"])
        lab.require(all(NODE.fullmatch(name) for name in host_names), "invalid native source node label")
        entries = {}
        for node in host_names:
            entries[node] = {"files": [], "endpoints": []}
        for target in scope["targets"]:
            node, alias, dns, fingerprint = [target[field] for field in ("node", "alias", "dns", "der")]
            if alias in ("dispatch", "handoff"):
                continue
            if alias == "workload":
                lab.require(any(host == node for host, _ in graph_repos), "workload listener has no declared service")
                continue
            lab.require(node in entries and ALIAS.fullmatch(alias) and DNS.fullmatch(dns) and
                        lab.DIGEST.fullmatch(fingerprint), "unrecognized source endpoint")
            ports[node].add((alias, dns))
            entries[node]["endpoints"].append({"alias": alias, "dns": dns, "sourceLeaf": fingerprint})
        repositories = trustfiles.deploy(entries, case_root, manifest, source_pins, graph_repos)
        for host, name in sorted(repositories):
            entries[host].setdefault("repositories", []).append(name)
        root = f"round-{stage}/nodes/"
        envelope = json.loads(lab.checked_file(case_root, f"round-{stage}/technical/readback.json", manifest, 1 << 20))
        pins = json.loads(lab.checked_file(case_root, "authorities/pins.json", manifest, 65536))
        expected = {"archive": set(pins["keys"].values()), "certificate": envelope["trust"]["certificate"]}
        for key in sorted(manifest):
            if not key.startswith(root):
                continue
            node, separator, relative = key[len(root):].partition("/")
            ext = Path(relative).suffix.lower()
            candidate = relative and re.fullmatch(r"[A-Za-z0-9_./-]{1,180}", relative) and not any(
                piece in ("", ".", "..") for piece in relative.split("/")
            )
            if separator and candidate and node in entries and ext not in TEXT.union(PUBLIC):
                raw = lab.checked_file(case_root, key, manifest, SIZE)
                if trustfiles.typed(relative, raw, Path(relative).name, source_plan["case"], expected):
                    entries[node]["files"].append(trustfiles.entry(relative, raw))
                    continue
            if not separator or not candidate or ext not in TEXT.union(PUBLIC):
                material[node][(stage, relative)] = "unselected artifact type or name"
                continue
            if not NODE.fullmatch(node):
                raise ValueError("unexpected asset node label")
            raw = lab.checked_file(case_root, key, manifest, SIZE)
            if PRIVATE.search(raw) or NONPORTABLE.search(raw) or (ext in PUBLIC and not public_only(raw)):
                material[node][(stage, relative)] = "private, non-portable or unrecognized public data"
                continue
            if ext in TEXT:
                try:
                    raw.decode("utf-8")
                except UnicodeError:
                    material[node][(stage, relative)] = "non-UTF8 configuration"
                    continue
                if b"\x00" in raw:
                    material[node][(stage, relative)] = "non-text configuration"
                    continue
            entries.setdefault(node, {"files": [], "endpoints": []})["files"].append({
                "path": relative, "sha256": lab.sha(raw), "data": base64.b64encode(raw).decode(),
            })
        phases[stage] = entries
    participants = {source_plan["participants"][role]["sourceRole"]: role for role in ("publisher", "receiver")}
    names = sorted(set(phases[1]).union(phases[2]).union(participants))
    descriptors = {}
    omitted = []
    counter = 0
    for name in names:
        allocation = {pair: PORT_START + index for index, pair in enumerate(sorted(ports[name]))}
        lab.require(all(port <= PORT_LIMIT for port in allocation.values()), "too many scoped node endpoints")
        cells = {}
        for stage in (1, 2):
            here = phases[stage].get(name)
            if here is not None:
                for service in here["endpoints"]:
                    service["port"] = allocation[service["alias"], service["dns"]]
                here["endpoints"].sort(key=lambda item: item["port"])
            cells[stage] = here
        active = any(cell and (cell["files"] or cell["endpoints"]) for cell in cells.values())
        role = participants.get(name)
        if not active and role is None:
            omitted.append({"node": name, "rounds": [stage for stage, cell in cells.items() if cell is not None],
                            "reason": "no sealed hosted service or safe local file evidence"})
            continue
        counter += 1
        lab.require(counter < 100, "case cannot be expressed by node slot")
        network = any(cell is not None and cell["endpoints"] for cell in cells.values())
        alts = {}
        if network and role and source_plan["transport"] == "file":
            alts = {"listenerRole": f"service-{counter:02d}"}
        descriptors[role or f"node-{counter:02d}"] = {
            "sourceNode": name,
            "lan": bool(network),
            "ports": sorted(allocation.values()),
            "rounds": [cells[1], cells[2]],
            **alts,
        }
    return {"schema": 1, "case": source_plan["case"], "nodes": descriptors, "omittedNodes": omitted,
            "unmaterialized": [
                {"node": node, "round": stage, "path": relative, "reason": reason}
                for node, files in sorted(material.items()) for (stage, relative), reason in sorted(files.items())
            ]}


def command(engine, container, *args, data=None, detached=False, optional=False):
    return engine.call("exec", "-d" if detached else "-i", container, "/estate", *args,
                       raw=lab.dump(data) if data is not None else None, optional=optional)


def host_start(engine, state, role, network, image):
    arguments = lab.flags(state["prefix"], network, role, hostname=lab.hostname(state, role))
    index = arguments.index("--entrypoint") + 1
    arguments[index] = "/estate"
    engine.call("run", "-d", *arguments, image, "idle")
    return lab.inspect_role(engine, state, role, network, image)


def control_slot(port):
    return {"alias": "absence-control", "dns": "absent.test", "port": port, "sourceLeaf": "0" * 64}


def request_for(role, descriptor, stage, endpoint, digest=""):
    return {"peer": role, "node": descriptor["sourceNode"], "stage": stage,
            "endpoint": endpoint, "manifestSHA256": digest}


def expect_absence(engine, item, identity, role, descriptor, stage, port):
    request = request_for(role, descriptor, stage, control_slot(port))
    check = json.loads(command(engine, identity, "absent-local", data=request))
    lab.require(check["absent"] is True and check["port"] == port, "unexpected listener control result")
    item["absentPorts"].append(check["port"])


def start(engine, state, descriptors, image, existing, report):
    prefix = state["prefix"]
    for role, descriptor in descriptors.items():
        if role not in existing:
            network = prefix
            report["containers"][role] = host_start(engine, state, role, network, image)
    if any(node["lan"] for node in descriptors.values()):
        report["containers"]["observer"] = host_start(engine, state, "observer", prefix, image)


def advance(engine, state, descriptors, number, report):
    observer = lab.resource(state, "observer")
    closes = []
    valid = []
    for role, descriptor in descriptors.items():
        name = lab.resource(state, role)
        stage = descriptor["rounds"][number - 1]
        item = {"node": descriptor["sourceNode"], "role": role, "stage": number,
                "absentPorts": [], "verifiedServices": [], "sourceNodeObserved": stage is not None}
        if stage is None:
            for port in descriptor["ports"] or [PORT_START]:
                expect_absence(engine, item, name, role, descriptor, number, port)
            valid.append(item)
            continue
        phase = {"node": descriptor["sourceNode"], "stage": number,
                 "files": stage["files"], "endpoints": stage["endpoints"]}
        seeded = json.loads(command(engine, name, "seed", number, data=phase))
        read_back = json.loads(command(engine, name, "file-check", number))
        expected = sorted([{"path": file["path"], "sha256": file["sha256"]} for file in stage["files"]],
                          key=lambda entry: entry["path"])
        fingerprint = lab.sha("".join(f'{entry["path"]}\t{entry["sha256"]}\n' for entry in expected).encode())
        lab.require(seeded["manifestSHA256"] == fingerprint == read_back["manifestSHA256"] and
                    read_back["files"] == expected, "node file readback mismatch")
        item["identity"] = read_back["identity"]
        item["files"] = expected
        item["repositories"] = [
            {"name": name, "files": [entry for entry in expected if entry["path"].startswith(f"apps/{name}/")]}
            for name in stage.get("repositories", [])
        ]
        lab.require(all(repository["files"] for repository in item["repositories"]),
                    "a declared node repository did not survive file readback")
        item["manifestSHA256"] = fingerprint
        listeners = {target["port"] for target in seeded["endpoints"]}
        for port in sorted(set(descriptor["ports"] or [PORT_START]).difference(listeners)):
            expect_absence(engine, item, name, role, descriptor, number, port)
        if seeded["endpoints"]:
            command(engine, name, "serve", number, detached=True)
            for service in seeded["endpoints"]:
                request = request_for(role, descriptor, number, service, fingerprint)
                for _ in range(12):
                    actual = command(engine, observer, "probe", data=request, optional=True)
                    if actual is not None:
                        item["verifiedServices"].append(json.loads(actual))
                        break
                    time.sleep(0.2)
                else:
                    raise ValueError(f"{role} / {service['alias']}: scoped endpoint did not respond")
            closes.append((name, role, descriptor, item, seeded["endpoints"]))
        valid.append(item)
    report["rounds"].append({"stage": number, "nodes": valid, "trust": trustfiles.compare(valid)})
    return closes


def finish_round(engine, stage, closures):
    for name, role, descriptor, item, endpoints in closures:
        result = json.loads(command(engine, name, "close", stage))
        lab.require(result["closed"] is True, "expected node listener was not closed")
        item["closedPorts"] = []
        for service in endpoints:
            request = request_for(role, descriptor, stage, service)
            closed = json.loads(command(engine, name, "absent-local", data=request))
            item["closedPorts"].append(closed["port"])

