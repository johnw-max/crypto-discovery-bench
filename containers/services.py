"""Read sealed service graphs and verify their captured handoffs in isolated Linux nodes."""
from __future__ import annotations

import base64
import json
import subprocess
import re
import time

import lab

ID = re.compile(r"[a-z][a-z0-9-]{0,17}")
ROLE = re.compile(r"node-[0-9]{2}")
SPKI = bytes.fromhex("302a300506032b6570032100")
PACKAGE_LIMIT = 192 * 1024
OBSERVER = "graph-observer"


def decode(value):
    lab.require(isinstance(value, str), "expected a base64 string in a sealed transaction")
    return base64.b64decode(value, validate=True)


def public_key(pem):
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*", pem)
    lab.require(match is not None, "service signer is not a single public SPKI")
    der = base64.b64decode(b"".join(match[1].split()), validate=True)
    lab.require(der.startswith(SPKI) and len(der) == len(SPKI) + 32, "service signer is not Ed25519")
    return base64.b64encode(der[len(SPKI):]).decode(), lab.sha(der)


def graph_source(root, observed, tag, source_manifest):
    graph_path = f"institutions/{tag}/services/graph.json"
    if graph_path not in source_manifest:
        return None
    raw = lab.checked_file(root, graph_path, source_manifest, 65536)
    graph = json.loads(raw)
    lab.require(isinstance(graph, dict) and isinstance(graph.get("nodes"), list) and
                len(graph["nodes"]) == 8, "invalid institution service graph")
    topology = {}
    for node in graph["nodes"]:
        name, title, mode, parents = (node[key] for key in ("id", "title", "mode", "parents"))
        lab.require(isinstance(name, str) and ID.fullmatch(name) and name not in topology and
                    isinstance(title, str) and title.strip() and mode in ("file", "tls") and
                    isinstance(parents, list) and all(isinstance(parent, str) and parent in topology for parent in parents)
                    and len(parents) == len(set(parents)), "service graph is malformed or not in topological order")
        topology[name] = {
            "id": name, "title": title, "mode": mode, "parents": parents, "host": "svc-" + name,
            "dns": f"{name}.{tag.lower()}.test",
        }
    case = (observed / tag).resolve(strict=True)
    lab.require(case.parent == observed.resolve(strict=True), "service evidence escaped observed root")
    manifest = lab.read_json(case / "files.json")
    stages = []
    for stage in (1, 2):
        scope_raw = lab.checked_file(case, f"round-{stage}/scope.json", manifest, 1 << 20)
        scope = json.loads(scope_raw)
        records = {}
        targets = {}
        for target in scope["targets"]:
            if target["alias"] == "workload":
                node = target["node"]
                lab.require(node not in targets, "duplicate workload listener in scope")
                targets[node] = target
        expected_tls = {node["host"] for node in topology.values() if node["mode"] == "tls"}
        lab.require(set(targets) == expected_tls, "scope service listeners do not match the signed handoff graph")
        for name, node in topology.items():
            host = node["host"]
            lab.require(host in scope["hosts"], f"graph host missing from actual scope: {host}")
            target = targets.get(host)
            if target is not None:
                lab.require(target["dns"] == node["dns"] and target.get("mode", "tls") == "tls" and
                            lab.DIGEST.fullmatch(target["der"]), f"wrong observed service listener: {host}")
            signer = lab.checked_file(case, f"round-{stage}/nodes/{host}/unit/signer.pem", manifest, 8192)
            key, key_sha = public_key(signer)
            transaction = lab.checked_file(case, f"round-{stage}/transactions/{name}.json", manifest, PACKAGE_LIMIT)
            envelope = json.loads(transaction)
            lab.require(isinstance(envelope, dict) and set(envelope) == {"payload", "signature"},
                        "invalid signed transaction envelope")
            payload, signature = decode(envelope["payload"]), decode(envelope["signature"])
            packet = json.loads(payload)
            expected = {parent: records[parent]["payloadSHA256"] for parent in node["parents"]}
            lab.require(len(signature) == 64 and isinstance(packet, dict) and
                        set(packet) == {"id", "stage", "parents", "result", "inputSHA256"} and
                        packet["inputSHA256"] == lab.sha(lab.checked_file(case, f"round-{stage}/transactions/{name}.input.json", manifest, PACKAGE_LIMIT)) and
                        packet["id"] == name and type(packet["stage"]) is int and packet["stage"] == stage and
                        packet["parents"] == expected and isinstance(packet["result"], dict),
                        f"transaction does not bind its original graph: {tag} R{stage} {name}")
            records[name] = {
                "key": key, "signerSPKISHA256": key_sha, "transactionSHA256": lab.sha(transaction),
                "transaction": base64.b64encode(transaction).decode(), "payloadSHA256": lab.sha(payload),
                "parents": expected, "observedLeafSHA256": target["der"] if target is not None else None,
            }
        stages.append({"stage": stage, "scopeSHA256": lab.sha(scope_raw), "records": records})
    upstream = {parent for node in topology.values() for parent in node["parents"]}
    return {
        "schema": 1, "case": tag, "sourceGraphSHA256": lab.sha(raw), "nodes": list(topology.values()),
        "sinks": [name for name in topology if name not in upstream], "rounds": stages,
    }


def verify_preparation(tool, graph):
    witnesses = []
    for cycle in graph["rounds"]:
        stage = cycle["stage"]
        rows = []
        for node in graph["nodes"]:
            record = cycle["records"][node["id"]]
            rows.append({"id": node["id"], "packet": record["transaction"],
                         **{field: record[field] for field in ("key", "payloadSHA256", "transactionSHA256", "parents")}})
        result = subprocess.run([tool, "check", str(stage)], input=lab.dump(rows), capture_output=True,
                                timeout=18, check=False)
        lab.require(result.returncode == 0,
                    f"offline transaction verification failed R{stage}: {result.stderr.decode(errors='replace')[:200]}")
        witness = json.loads(result.stdout)
        lab.require(witness == {"stage": stage, "verified": len(rows)}, "offline verifier receipt mismatch")
        witnesses.append(witness)
    return witnesses


def bind_roles(graph, descriptors):
    if graph is None:
        return
    by_host = {value["sourceNode"]: role for role, value in descriptors.items()}
    for item in graph["nodes"]:
        role = by_host.get(item["host"])
        lab.require(role is not None and ROLE.fullmatch(role), f"service source host has no distinct runtime node: {item['host']}")
        item["role"] = role
    lab.require(len({node["role"] for node in graph["nodes"]}) == len(graph["nodes"]), "two distinct service hosts share a container")


def command(engine, state, role, action, *tail, data=None, raw=None, detached=False, optional=False):
    lab.require(raw is None or data is None, "conflicting service input channels")
    container = lab.resource(state, role)
    payload = lab.dump(data) if data is not None else raw
    result = engine.call("exec", "-d" if detached else "-i", container, "/graph", action, *tail,
                         raw=payload, optional=optional)
    if action == "export" or detached or result is None:
        return result
    return json.loads(result)


def observer_start(engine, state, image):
    prefix = state["prefix"]
    options = lab.flags(prefix, prefix, OBSERVER)
    options[options.index("--entrypoint") + 1] = "/graph"
    engine.call("run", "-d", *options, image, "idle")
    return lab.inspect_role(engine, state, OBSERVER, prefix, image)


def upstream_for(node, record, tls=None):
    return {
        "id": node["id"], "mode": node["mode"], "peer": node["role"], "dns": node["dns"],
        "key": record["key"], "payloadSHA256": record["payloadSHA256"],
        "transactionSHA256": record["transactionSHA256"], **({"tls": tls} if tls else {}),
    }


def file_packet(engine, state, parent, stage):
    raw = command(engine, state, parent["role"], "export", stage)
    return base64.b64encode(raw).decode()


def wait_started(engine, state, node, stage):
    for _ in range(12):
        ready = command(engine, state, node["role"], "listener", stage, optional=True)
        if ready is not None:
            return ready
        time.sleep(0.2)
    raise ValueError(f"{node['id']}: declared local workload listener did not start")


def advance(engine, state, graph, stage, report):
    nodes = {item["id"]: item for item in graph["nodes"]}
    cycle = graph["rounds"][stage - 1]
    records = cycle["records"]
    emitted = {}
    services = []
    evidence = {"stage": stage, "scopeSHA256": cycle["scopeSHA256"], "nodes": [], "sinks": []}
    report["rounds"].append(evidence)
    for node in graph["nodes"]:
        name, role = node["id"], node["role"]
        record = records[name]
        parents = []
        supplied = {}
        for identifier in node["parents"]:
            parent = nodes[identifier]
            parents.append(upstream_for(parent, records[identifier], emitted[identifier].get("tls")))
            if parent["mode"] == "file":
                supplied[identifier] = file_packet(engine, state, parent, stage)
        config = {
            "id": name, "stage": stage, "mode": node["mode"], "dns": node["dns"], "parents": parents,
            "key": record["key"], "packet": record["transaction"], "transactionSHA256": record["transactionSHA256"],
            "payloadSHA256": record["payloadSHA256"],
        }
        seeded = command(engine, state, role, "seed", stage, data=config)
        lab.require(seeded["payloadSHA256"] == record["payloadSHA256"], "service seed readback changed")
        active = command(engine, state, role, "activate", stage, data={"files": supplied})
        lab.require(active["payloadSHA256"] == record["payloadSHA256"] and active["signatureVerified"] is True and
                    active["parents"] == record["parents"], f"{name}: actual service handoff differs from source")
        entry = {
            "id": name, "sourceHost": node["host"], "runtimeRole": role, "mode": node["mode"],
            "signerSPKISHA256": record["signerSPKISHA256"], "observedLeafSHA256": record["observedLeafSHA256"],
            "receipt": active,
        }
        if node["mode"] == "tls":
            command(engine, state, role, "serve", stage, detached=True)
            entry["listener"] = wait_started(engine, state, node, stage)
            services.append((node, entry))
        else:
            absent = command(engine, state, role, "absent", stage)
            lab.require(absent["refused"] is True, "file service unexpectedly listened")
            entry["fileOnlyControl"] = absent
        emitted[name] = seeded
        evidence["nodes"].append(entry)
    for identifier in graph["sinks"]:
        node = nodes[identifier]
        record = records[identifier]
        params = {"peer": upstream_for(node, record, emitted[identifier].get("tls"))}
        if node["mode"] == "file":
            params["packet"] = file_packet(engine, state, node, stage)
        receipt = command(engine, state, OBSERVER, "observe", stage, data=params)
        lab.require(receipt["payloadSHA256"] == record["payloadSHA256"] and receipt["signatureVerified"] is True,
                    "sink transaction was not independently observed")
        evidence["sinks"].append(receipt)
    return services


def finish_round(engine, state, graph, stage, listeners):
    for node, entry in listeners:
        identifier = node["id"]
        count = sum(identifier in other["parents"] for other in graph["nodes"]) + (identifier in graph["sinks"])
        entry["close"] = command(engine, state, node["role"], "stop", stage)
        lab.require(entry["close"]["refused"] is True and entry["close"]["successfulDeliveries"] == count,
                    "actual provider requests or post-round listener state differ from the signed graph")
