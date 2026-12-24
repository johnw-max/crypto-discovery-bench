"""Read sealed service graphs and verify their captured handoffs in isolated Linux nodes."""
from __future__ import annotations

import base64
import json
import subprocess
import re
import ssl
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


def cert_der(pem):
    """One public X.509 object, with exact DER identity."""
    match = re.fullmatch(rb"\s*(-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?\s*-----END CERTIFICATE-----)\s*", pem)
    lab.require(match is not None, "graph TLS material is not a single public certificate")
    return ssl.PEM_cert_to_DER_cert(match[1].decode("ascii"))


def graph_tls_material(graph, read_public):
    """Bind each live source leaf to sealed public cert bytes, including missing file cases.

    read_public(stage, host, name, required) returns only verified public bytes or None.
    The source exact DER digest, not a guessed host/profile, permits a prior public leaf.
    """
    leaves, issuers, expected = {}, {}, []
    for cycle in graph["rounds"]:
        stage = cycle["stage"]
        for node in graph["nodes"]:
            record = cycle["records"][node["id"]]
            if node["mode"] != "tls":
                continue
            source_leaf = record["observedLeafSHA256"]
            lab.require(isinstance(source_leaf, str) and lab.DIGEST.fullmatch(source_leaf),
                        "graph TLS source leaf is unresolved")
            host = node["host"]
            issuer = read_public(stage, host, "issuer.pem", True)
            issuer_sha = lab.sha(cert_der(issuer))
            issuers[issuer_sha] = issuer.decode("ascii")
            current = read_public(stage, host, "service.crt", False)
            if current is not None:
                current_sha = lab.sha(cert_der(current))
                lab.require(current_sha == source_leaf, "graph live leaf differs from sealed public certificate")
                leaves[current_sha] = current.decode("ascii")
            previous = read_public(stage, host, "previous.crt", False)
            if previous is not None:
                previous_sha = lab.sha(cert_der(previous))
                leaves[previous_sha] = previous.decode("ascii")
            expected.append((stage, node["id"], node["dns"], source_leaf, issuer_sha))
    profiles = {}
    for stage, identifier, dns, source_leaf, issuer_sha in expected:
        lab.require(source_leaf in leaves, f"graph TLS public leaf unavailable: {identifier} R{stage}; re-prepare with source evidence")
        entry = profiles.setdefault(source_leaf, {"leafPEM": leaves[source_leaf], "issuerPEM": issuers[issuer_sha], "names": []})
        lab.require(lab.sha(cert_der(entry["issuerPEM"].encode("ascii"))) == issuer_sha,
                    "same source leaf refers to different source issuers")
        if dns not in entry["names"]:
            entry["names"].append(dns)
    for entry in profiles.values():
        entry["names"].sort()
    lab.require(profiles, "graph contains no bound TLS profiles")
    return profiles


def validate_tls_profiles(graph):
    source = graph.get("tlsSourceProfiles")
    profiles = graph.get("tlsProfiles")
    lab.require(isinstance(source, dict) and isinstance(profiles, dict) and source and set(source) == set(profiles),
                "prepared graph lacks verified TLS profile evidence; re-prepare from matching observations")
    expected = {}
    for cycle in graph["rounds"]:
        for node in graph["nodes"]:
            record = cycle["records"][node["id"]]
            if node["mode"] == "tls":
                expected.setdefault(record["observedLeafSHA256"], set()).add(node["dns"])
    lab.require(set(expected) == set(profiles), "incomplete graph TLS leaf coverage")
    for digest, profile in profiles.items():
        raw = source[digest]
        lab.require(lab.sha(cert_der(raw["leafPEM"].encode("ascii"))) == digest and
                    lab.sha(cert_der(raw["issuerPEM"].encode("ascii"))) == profile["sourceIssuerSHA256"] and
                    profile["sourceLeafSHA256"] == digest and
                    profile["algorithm"] == "ECDSA-P256" and
                    all(lab.DIGEST.fullmatch(profile[k]) for k in ("sourceSPKISHA256", "sourceIssuerSPKISHA256")) and
                    set(profile["names"]) == set(raw["names"]) == expected[digest],
                    "prepared graph TLS profile identity differs")
    return profiles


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
                **({"sourceEndpoint": lab.endpoint_identity(host, target["dns"], target["port"])}
                   if target is not None else {}),
            }
        stages.append({"stage": stage, "scopeSHA256": lab.sha(scope_raw), "records": records})
    upstream = {parent for node in topology.values() for parent in node["parents"]}
    result = {
        "schema": 1, "case": tag, "sourceGraphSHA256": lab.sha(raw), "nodes": list(topology.values()),
        "sinks": [name for name in topology if name not in upstream], "rounds": stages,
    }
    def read_public(stage, host, name, required):
        path = f"round-{stage}/nodes/{host}/unit/{name}"
        if path not in manifest:
            lab.require(not (case / path).exists() and not required, "required graph public TLS certificate is absent or unsealed")
            return None
        return lab.checked_file(case, path, manifest, 65536)
    result["tlsSourceProfiles"] = graph_tls_material(result, read_public)
    return result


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
    # Existing host-native verifier additionally parses the exact sealed X.509
    # public bytes and verifies leaf/SAN/SPKI/issuer without private key access.
    result = subprocess.run([tool, "tls-profiles"], input=lab.dump(graph["tlsSourceProfiles"]),
                            capture_output=True, check=False)
    lab.require(result.returncode == 0, "offline graph TLS identity verification failed: " + result.stderr.decode(errors="replace")[:200])
    graph["tlsProfiles"] = json.loads(result.stdout)
    validate_tls_profiles(graph)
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


def issue_tls(engine, state, graph, report):
    """One isolated synthetic credential issuance for the entire two-round graph."""
    profiles = validate_tls_profiles(graph)
    result = command(engine, state, OBSERVER, "issue-tls", data=graph["tlsSourceProfiles"])
    lab.require(result["sourceProfiles"] == profiles, "runtime independently parsed graph source profiles differ")
    issued = result["issued"]
    lab.require(set(issued) == set(profiles), "runtime graph TLS leaf coverage differs")
    public = {key: {k: item[k] for k in ("leafSHA256", "spkiSHA256", "issuerSHA256", "issuerSPKISHA256", "algorithm", "names")}
              for key, item in issued.items()}
    for source_leaf, record in public.items():
        lab.require(record["algorithm"] == profiles[source_leaf]["algorithm"] and
                    record["names"] == profiles[source_leaf]["names"] and
                    all(lab.DIGEST.fullmatch(record[k]) for k in ("leafSHA256", "spkiSHA256", "issuerSHA256", "issuerSPKISHA256")),
                    "runtime graph TLS certificate characteristics differ from source")
    for a, pa in profiles.items():
        for b, pb in profiles.items():
            for source_key, runtime_key in (("sourceLeafSHA256", "leafSHA256"),
                                            ("sourceSPKISHA256", "spkiSHA256"),
                                            ("sourceIssuerSHA256", "issuerSHA256"),
                                            ("sourceIssuerSPKISHA256", "issuerSPKISHA256")):
                lab.require((pa[source_key] == pb[source_key]) == (public[a][runtime_key] == public[b][runtime_key]),
                            "runtime graph leaf/key/issuer relationship differs from source")
    report["tlsProfiles"] = public
    return issued


def graph_tls_probe_request(graph, node, record, stage, seeded_tls, credentials):
    """Request old-root rejection only for an exact source-observed issuer change."""
    request = {"peer": upstream_for(node, record, seeded_tls)}
    if stage != 2:
        return request, None
    prior = graph["rounds"][0]["records"][node["id"]]["observedLeafSHA256"]
    current = record["observedLeafSHA256"]
    profiles = graph["tlsProfiles"]
    if profiles[prior]["sourceIssuerSHA256"] == profiles[current]["sourceIssuerSHA256"]:
        return request, None
    root = credentials[prior]["root"]
    prior_sha = credentials[prior]["issuerSHA256"]
    lab.require(lab.sha(cert_der(root.encode("ascii"))) == prior_sha and
                credentials[current]["issuerSHA256"] != prior_sha,
                "previous graph runtime root does not match source issuer change")
    request["previousRoot"] = root
    return request, prior_sha


def advance(engine, state, graph, stage, report, credentials):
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
        if node["mode"] == "tls":
            config["tls"] = credentials[record["observedLeafSHA256"]]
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
            expected_tls = report["tlsProfiles"][record["observedLeafSHA256"]]
            lab.require(all(entry["listener"].get(k) == expected_tls[k] for k in
                            ("leafSHA256", "spkiSHA256", "issuerSHA256", "issuerSPKISHA256", "algorithm", "names")), "actual graph listener TLS identity differs")
            lab.require(seeded["tls"]["leafSHA256"] == expected_tls["leafSHA256"],
                        "graph TLS seed identity differs")
            probe_request, prior_sha = graph_tls_probe_request(graph, node, record, stage, seeded["tls"], credentials)
            entry["tlsObservation"] = command(engine, state, OBSERVER, "probe-tls", stage, data=probe_request)
            if prior_sha:
                lab.require(entry["tlsObservation"].get("previousIssuerRejected") is True and
                            entry["tlsObservation"].get("previousIssuerSHA256") == prior_sha and
                            entry["tlsObservation"].get("previousIssuerError") == "unknown-authority",
                            "previous source graph issuer rejection is not verified")
            else:
                lab.require("previousIssuerRejected" not in entry["tlsObservation"],
                            "unexpected previous graph issuer assertion")
            lab.require(all(entry["tlsObservation"].get(k) == expected_tls[k] for k in
                            ("leafSHA256", "spkiSHA256", "issuerSHA256", "issuerSPKISHA256", "algorithm", "names"))
                        and entry["tlsObservation"]["sni"] == node["dns"] and
                        int(entry["tlsObservation"]["port"]) == 8700 + stage,
                        "independent graph TLS handshake identity differs")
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
