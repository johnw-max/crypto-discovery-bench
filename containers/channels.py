"""Bind archived channel packets, virtual sites and pinned source evidence."""
from __future__ import annotations

import base64

from collections import defaultdict

import ipaddress

import json

from pathlib import Path

import re

import time

import lab

SITE_ROLES = ("edge", "origin-1", "origin-2")

RUN_ROLES = (*SITE_ROLES, "sni-observer")

DNS = re.compile(r"[a-z0-9][a-z0-9.-]{1,92}\.test")

SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,35}")

def serialized(packet):
    return json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode()


def certificate(info, dns):
    lab.require(info["cert"] and DNS.fullmatch(dns), "channel certificate unresolved")
    value = {name: info[field] for name, field in (
        ("sourceLeaf", "cert"), ("sourceSPKI", "spki"), ("sourceIssuer", "issuer"), ("sourceAnchor", "anchor")
    )}
    lab.require(all(lab.DIGEST.fullmatch(part) for part in value.values()), "invalid source certificate fingerprint")
    names = info.get("dns")
    lab.require(isinstance(names,list) and bool(names) and len(set(names))==len(names)
                and all(isinstance(name,str) and (DNS.fullmatch(name) or
                         (name.startswith("*.") and DNS.fullmatch(name[2:]))) for name in names),
                "invalid sealed source certificate DNS names")
    lab.require(any(name==dns or (name.startswith("*.") and dns.endswith(name[1:]) and
                                   dns.count(".")==name.count(".")) for name in names),
                "source certificate does not cover observed service name")
    return {**value, "names": sorted(names)}


def route_key(point):
    ip = ipaddress.ip_address(point["ip"])
    lab.require(ip.is_loopback and 1 <= point["port"] <= 65535 and DNS.fullmatch(point["dns"]) and
                lab.DIGEST.fullmatch(point["der"]), "readback route is not a sealed local fixture")
    return (str(ip), point["port"], point["dns"], point["der"])


def collector_scope(case, stage, manifest):
    name = f"round-{stage}/observation.json"
    if name not in manifest:
        lab.require(not (case / name).exists(), "collector metadata is present but unsealed")
        return None
    observed = json.loads(lab.checked_file(case, name, manifest, 1 << 20))
    sampled = set()
    for record in observed["files"]:
        if record["mode"] != "probe" or record["exit"] != 0:
            continue
        filename = record["file"]
        lab.require(re.fullmatch(r"[A-Za-z0-9_-]+\.jsonl", filename), "invalid probe evidence name")
        output = lab.checked_file(case, f"inventory/results/round-{stage}/{filename}", manifest, 2 << 20)
        lab.require(lab.sha(output) == record["sha256"], "collector observation receipt binding changed")
        for argument in record["args"]:
            match = re.fullmatch(r"tls://([0-9.]+):([0-9]{1,5})#([a-z0-9.-]+\.test)", argument)
            lab.require(match, "unrecognized local collector target")
            ip, port, dns = match.groups()
            lab.require(ipaddress.ip_address(ip).is_loopback, "collector target is outside fixture scope")
            sampled.add((ip, int(port), dns))
    return sampled


def settings(case, manifest, stage, edge, service, route_policy, dns, backend_dns):
    name = f"round-{stage}/nodes/{edge}/virtual/nginx/conf.d/{service}.conf"
    if route_policy == "select":
        lab.require(name not in manifest, "disabled source site appears in active configuration")
        return {"included": False}
    raw = lab.checked_file(case, name, manifest).decode("utf-8")
    lab.require(f"server_name {dns};" in raw, "source SNI configuration differs")
    if route_policy == "cached":
        lab.require("root /srv/editions;" in raw and "proxy_pass" not in raw, "source cache configuration differs")
    else:
        lab.require(re.search(r"proxy_pass https://" + re.escape(backend_dns) + r":[0-9]+;", raw),
                    "source upstream configuration differs")
    return {"included": True, "sourceSHA256": lab.sha(raw.encode())}


# Supported generic generator contracts. The portable profile is an explicitly
# reviewed replacement of the native source; never infer policy from a case name.
_ARCHIVE_GENERATOR_PINS = {
    "routes.py": "8f480cd8d72f5da5351cf07b21fa69cfa4e544f5d1764277801496abcb9c59f3",
    "sites.py": "4926ec8e87d3678501879f28873d1cfe7d22c876b0cec9bac1ccbdefd3117a00",
    "plant.py": "b57519f6fe5d8808a7d7ff34724e53ae7c9c0998bfb52079d6c3e161109987ab",
}
_PORTABLE_ARCHIVE_PINS = {
    "portable/overlay/routes.py": "52a19c251c96e94276de16adf6cde3a01d6bec90314bb6a36c450fc974c90176",
    "portable/overlay/plant.py": "6b7f4305d7dfc3d3836cc1b73a530814f19a82b958f36629050375430fba97f5",
    "portable/overlay-lock.json": "4b04ef7bc1c2885b810661151f4cec01214a7f6e18ac69a4b5346e8c6dfd4e37",
}


def archive_generators(source, scheme, case, manifest):
    """Bind the reviewed generic source/portable generator, not source secrets."""
    provenance = {}
    for name, pin in _ARCHIVE_GENERATOR_PINS.items():
        raw = lab.checked_file(source, name, scheme)
        lab.require(lab.sha(raw) == pin, "unreviewed archive transport generator")
        provenance[name] = pin
    if "capability.json" in manifest:
        capability = json.loads(lab.checked_file(case, "capability.json", manifest, 65536))
        lab.require(capability.get("profile_id") == "linux-amd64-v1" and
                    capability.get("overlay_lock_sha256") == _PORTABLE_ARCHIVE_PINS["portable/overlay-lock.json"],
                    "unreviewed archive execution profile")
        repo = source.parent
        for name, pin in _PORTABLE_ARCHIVE_PINS.items():
            lab.checked_file(repo, name, _PORTABLE_ARCHIVE_PINS)
            provenance[name] = pin
    else:
        lab.require(not (case / "capability.json").exists(), "unsealed archive execution profile")
    return provenance


def archive_transport(provenance, *, origin, position, witness, leaf, readback_sha):
    """Separate what the generator configured from an actual sealed handshake.

    Both reviewed generators give the second origin a single-listener
    prime256v1 restriction. The context switch does not discard that
    restriction. Front and first-origin groups are not source-policy pins.
    A source reply is an observation, not a configured cipher restriction.
    """
    lab.require(position in (1, 2), "unknown archive service position")
    if witness is not None:
        lab.require(witness.get("der") == leaf and witness.get("status") == 200 and
                    witness.get("tls") in ("TLSv1.2", "TLSv1.3") and
                    isinstance(witness.get("cipher"), str) and bool(witness["cipher"]),
                    "invalid sealed archive transport observation")
    return {
        "sourceConfiguredMinTLS": "TLSv1.2",
        "sourceConfiguredALPN": ["http/1.1"],
        "sourceConfiguredGroup": "P-256" if origin and position == 2 else None,
        "sourceObservedTLS": witness["tls"] if witness is not None else None,
        "sourceObservedCipher": witness["cipher"] if witness is not None else None,
        "sourceObservedGroup": None,
        "sourceObservedALPN": None,
        "sourceKeyAlgorithm": "EC",
        "sourceKeyBits": 256,
        "sourceKeyCurve": "P-256",
        "provenance": {"generatorSHA256": provenance, "readbackSHA256": readback_sha},
    }


def plan_source(source, observed, prepared):
    core, docs = lab.prepared(prepared)
    tag = core["case"]
    source = source.resolve(strict=True)
    case = (observed / tag).resolve(strict=True)
    lab.require(case.parent == observed.resolve(strict=True), "escaped observed case root")
    scheme = lab.source_manifest(source)
    manifest = lab.read_json(case / "files.json")
    raw_channels = lab.checked_file(source, f"institutions/{tag}/channels.json", scheme)
    channel_spec = json.loads(raw_channels)
    generator_pins = archive_generators(source, scheme, case, manifest)
    edge = channel_spec["edge"]
    lab.require(SAFE_NAME.fullmatch(edge) and SAFE_NAME.fullmatch(channel_spec["domain"]) and
                len(channel_spec["channels"]) == 2, "unsupported local two-site bundle")
    pin_name = "authorities/pins.json"
    pin_bytes = lab.checked_file(case, pin_name, manifest)
    authorities = json.loads(pin_bytes)
    lab.require(type(authorities["issued_at"]) is int and authorities["issued_at"] > 0 and
                isinstance(authorities["keys"], dict), "independent authority pins unavailable")
    phases = []
    profiles = {}
    identity_socket = None
    for stage, core_doc in enumerate(docs, 1):
        scope = json.loads(lab.checked_file(case, f"round-{stage}/scope.json", manifest, 1 << 20))
        lab.require(scope["phase"] == stage and edge in scope["hosts"], "edge missing from sealed topology")
        source_targets = {route_key(target): target["node"] for target in scope["targets"]}
        collector = collector_scope(case, stage, manifest)
        readback_raw = lab.checked_file(case, f"round-{stage}/technical/readback.json", manifest, 2 << 20)
        readback = json.loads(readback_raw)
        lab.require(readback["stage"] == stage and len(readback["routes"]) == len(readback["items"]) == 2,
                    "source readback is incomplete")
        staged = []
        for position, (channel, route, item) in enumerate(zip(channel_spec["channels"], readback["routes"], readback["items"]), 1):
            service = channel["name"]
            origin = channel["mirror"]
            lab.require(SAFE_NAME.fullmatch(service) and SAFE_NAME.fullmatch(origin), "unsafe source host or channel name")
            node_dns = f'{service}.{channel_spec["domain"]}.test'
            front_key, back_key = route_key(route["peer"]), route_key(route["upstream"])
            origin_dns = back_key[2]
            lab.require(front_key[2] == node_dns and origin_dns in (f"{origin}.test", f'{origin}.{channel_spec["domain"]}.test') and
                        source_targets.get(back_key) == origin, "sealed source route topology mismatch")
            if identity_socket is None:
                identity_socket = front_key[:2]
            lab.require(front_key[:2] == identity_socket, "the source does not retain one edge listener")
            sampled = route["sampled"]
            lab.require(type(sampled) is bool and (source_targets.get(front_key) == edge) == sampled and
                        (collector is None or (front_key[:3] in collector) == sampled), "configured and actually sampled source routes were mixed")
            policy = route["policy"]
            lab.require(policy in ("cached", "proxied", "select"), "unknown archive policy")
            configuration = settings(case, manifest, stage, edge, service, policy, node_dns, origin_dns)
            plain = item["content"]
            origin_path = "document.json" if channel["source"] == "outgoing" else "result.json"
            origin_bytes = lab.checked_file(case, f"round-{stage}/exchange/{origin_path}", manifest)
            if origin_path == "document.json":
                lab.require(origin_bytes == core_doc, "archive prepared core byte binding differs")
            source_record = json.loads(origin_bytes)
            if origin_path == "document.json":
                source_record = source_record["document"]
            lab.require(plain["stage"] == stage and plain["service"] == service and plain["channel"] == channel["source"]
                        and plain["field"] == channel["field"] and plain["document"] == lab.sha(origin_bytes) and
                        plain["value"] == source_record.get(plain["field"]), "archive packet source field differs")
            issuer = authorities["keys"].get(service)
            lab.require(issuer is not None and lab.DIGEST.fullmatch(issuer), "missing independent issuer pin")
            issuer_der = lab.checked_file(case, f"authorities/{service}.der", manifest)
            lab.require(lab.sha(issuer_der) == issuer and authorities["issued_at"] <= readback["issuance"]["start"] and
                        base64.b64decode(item["packet"]["publicKey"], validate=True) == issuer_der,
                        "packet issuer is not the independent public key")
            packet = serialized(item["packet"])
            lab.require(len(packet) == route["reply"]["bytes"] and lab.sha(packet) == route["reply"]["sha256"] and
                        route["reply"]["status"] == 200 and item["packet"]["algorithm"] == channel["method"] and
                        item["packet"]["kdf"] == channel_spec["derive"], "source packet and served bytes differ")
            for meta, key in ((route["leaf"], front_key), (route["origin_leaf"], back_key)):
                profile = certificate(meta, key[2])
                lab.require(profile["sourceLeaf"] == key[3], "readback certificate does not bind to actual leaf")
                entry = profiles.setdefault(key[3], profile)
                lab.require(entry == profile, "source leaf identity or SAN set changed")
            successful = [event for event in readback["requests"]
                          if event.get("name") == node_dns and event.get("status") == 200]
            lab.require(len(successful) == 1, "archive source reply does not identify one successful route")
            front_policy = archive_transport(generator_pins, origin=False, position=position,
                                             witness=route["reply"], leaf=front_key[3], readback_sha=lab.sha(readback_raw))
            origin_policy = archive_transport(generator_pins, origin=True, position=position,
                                              witness=successful[0].get("origin"), leaf=back_key[3], readback_sha=lab.sha(readback_raw))
            staged.append({
                "frontTransport": front_policy, "originTransport": origin_policy,
                "service": service, "dns": node_dns, "sourceNode": edge, "originDNS": origin_dns,
                "originNode": origin, "originRole": f"origin-{position}",
                "sourceEndpoint": lab.endpoint_identity(edge, node_dns, front_key[1]),
                "originSourceEndpoint": lab.endpoint_identity(origin, origin_dns, back_key[1]),
                "sourceCollectorState": "not-collected" if collector is None else ("sampled" if sampled else "not-sampled"),
                "sourcePolicy": policy, "effectivePolicy": "cached" if policy == "cached" else "proxied",
                "sourceFrontLeaf": front_key[3], "sourceOriginLeaf": back_key[3], "configuration": configuration,
                 "packet": base64.b64encode(packet).decode(), "packetSHA256": lab.sha(packet),
                "packetAuthority": {"issuer": issuer, "service": service, "stage": stage,
                                    "channel": channel["source"], "field": channel["field"],
                                    "algorithm": channel["method"], "kdf": channel_spec["derive"]},
                "sourceInputSHA256": lab.sha(origin_bytes),
            })
        phases.append({"stage": stage, "routes": staged, "readbackSHA256": lab.sha(readback_raw)})
    return {"schema": 1, "case": tag, "arch": core["arch"], "rounds": phases, "profiles": list(profiles.values()),
            "channelsSHA256": lab.sha(raw_channels), "authorityPinsSHA256": lab.sha(pin_bytes), "corePlanSHA256": lab.sha((prepared / "plan.json").read_bytes()),
            "sourceListenerFingerprint": lab.sha(lab.dump(identity_socket))}


def cli_call(engine, host, *action, data=None, detached=False, optional=False):
    result = engine.call("exec", "-d" if detached else "-i", host, "/site", *action,
                         raw=lab.dump(data) if data is not None else None, optional=optional)
    return result if detached or result is None else json.loads(result)


def deployed(engine, state, role, image):
    access = lab.flags(state["prefix"], state["prefix"], role, hostname=lab.hostname(state, role))
    access[access.index("--entrypoint") + 1] = "/site"
    engine.call("run", "-d", *access, image, "idle")
    return lab.inspect_role(engine, state, role, state["prefix"], image)


def filtered(cred):
    return {key: cred[key] for key in ("trust", "leafSHA256", "spkiSHA256")}


def boot_configs(plan, credentials):
    configs = {name: {"role": name, "rounds": {1: [], 2: []}} for name in SITE_ROLES}
    for cycle in plan["rounds"]:
        stage = cycle["stage"]
        for row in cycle["routes"]:
            front = credentials[row["sourceFrontLeaf"]]
            backend = credentials[row["sourceOriginLeaf"]]
            origin = row["originRole"]
            shared = {"packetSHA256": row["packetSHA256"]}
            configs[origin]["rounds"][stage].append({
                **shared, "dns": row["originDNS"], "policy": "origin", "packet": row["packet"], "credential": backend,
                "group": row["originTransport"]["sourceConfiguredGroup"] or "",
            })
            entry = {
                **shared, "dns": row["dns"], "policy": row["effectivePolicy"], "credential": front,
            }
            if entry["policy"] == "cached":
                entry["packet"] = row["packet"]
            else:
                entry["target"] = {"role": origin, "dns": row["originDNS"], "credential": filtered(backend)}
            configs["edge"]["rounds"][stage].append(entry)
    return configs


def settled_listener(engine, name):
    for _ in range(15):
        value = cli_call(engine, name, "listener", optional=True)
        if value is not None:
            return value
        time.sleep(0.2)
    raise ValueError("synthetic listener did not start")


def prove_certificates(plan, creds):
    aliases = sorted(creds)
    profile_map = {profile["sourceLeaf"]: profile for profile in plan["profiles"]}
    lab.require(set(aliases) == set(profile_map), "new certificate set differs from sealed identities")
    emitted = set()
    by_source_spki = {}
    by_live_spki = {}
    for source in aliases:
        actual = creds[source]
        leaf, spki = actual["leafSHA256"], actual["spkiSHA256"]
        source_spki = profile_map[source]["sourceSPKI"]
        lab.require(leaf not in emitted and by_source_spki.get(source_spki, spki) == spki and
                    by_live_spki.get(spki, source_spki) == source_spki, "leaf and key partitions differ from source")
        emitted.add(leaf)
        by_source_spki[source_spki] = spki
        by_live_spki[spki] = source_spki



def start(engine, state, plan, image, report):
    prefix = state["prefix"]
    for role in RUN_ROLES:
        report["archiveRoles"][role] = deployed(engine, state, role, image)
    issued = engine.call("run", "--rm", "-i", *[("/site" if flag == "/lab" else flag) for flag in
        lab.flags(prefix, "none", "issuer")], image, "issue", raw=lab.dump(plan["profiles"]))
    credentials = json.loads(issued)
    prove_certificates(plan, credentials)
    configs = boot_configs(plan, credentials)
    listeners = {}
    for role, cfg in configs.items():
        host = lab.resource(state, role)
        cli_call(engine, host, "configure", data=cfg)
        cli_call(engine, host, "serve", detached=True)
        listeners[role] = settled_listener(engine, host)
    observer = lab.resource(state, "sni-observer")
    report["listener"] = listeners
    return credentials, listeners, observer


def advance(engine, state, plan, report, context, selected):
    credentials, listeners, observer = context
    cycle = plan["rounds"][selected-1]
    stage = cycle["stage"]
    if stage == 2:
        for role in (*SITE_ROLES[1:], "edge"):
            host = lab.resource(state, role)
            lab.require(cli_call(engine, host, "activate", 2) == {"active": 2}, "archive reload failed")
            lab.require(settled_listener(engine, host) == listeners[role], "reload recreated a listener")
    results = []
    for index, row in enumerate(cycle["routes"]):
        destination = {"role": "edge", "dns": row["dns"],
                       "credential": filtered(credentials[row["sourceFrontLeaf"]])}
        shape = {"destination": destination, "stage": stage, "archive": row["packetAuthority"]}
        outcome = cli_call(engine, observer, "probe", data=shape)
        lab.require(outcome["status"] == 200 and outcome["packetSHA256"] == row["packetSHA256"] and
                    outcome["server"] == row["dns"] and outcome["leafSHA256"] == destination["credential"]["leafSHA256"] and
                    outcome["archiveSignatureVerified"] is True and
                    outcome["archiveIssuerSPKI"] == row["packetAuthority"]["issuer"],
                    "actual archive response differs from the sealed source packet")
        other = cycle["routes"][1-index]["dns"]
        crossed = cli_call(engine, observer, "probe", data={**shape, "host": other})
        stale = cli_call(engine, observer, "probe", data={**shape, "stage": 3-stage})
        lab.require(crossed["status"] == 421 and crossed["bytes"] == 0 and
                    stale["status"] == 404 and stale["bytes"] == 0, "archive boundary controls failed")
        result = {key: row[key] for key in (
            "service", "dns", "sourceNode", "originNode", "sourcePolicy", "sourceCollectorState",
            "sourceFrontLeaf", "configuration", "frontTransport", "originTransport",
        )}
        lab.require(outcome["archiveWrongIssuerRejected"] is True, "non-pinned issuer was accepted")
        lab.require(outcome["runtimeTransport"]["alpn"] == "http/1.1", "archive front ALPN differs from source policy")
        result.update({"actual": outcome, "controls": {"crossedHost": crossed["status"],
                                                        "otherRound": stale["status"], "issuer": "bad-issuer"}})
        if "originSourceEndpoint" in row:
            origin = {"role": row["originRole"], "dns": row["originDNS"],
                      "credential": filtered(credentials[row["sourceOriginLeaf"]])}
            measured = cli_call(engine, observer, "probe", data={"destination": origin, "stage": stage, "control": "tls-only"})
            lab.require(measured["role"] == origin["role"] and measured["server"] == origin["dns"] and
                        measured["leafSHA256"] == origin["credential"]["leafSHA256"] and measured["status"] == 0 and
                        measured["bytes"] == 0, "archive origin TLS identity mismatch")
            lab.require(measured["runtimeTransport"]["alpn"] == "http/1.1", "archive origin ALPN differs from source policy")
            result["originTLS"] = measured
            if row["originTransport"]["sourceConfiguredGroup"] == "P-256":
                positive = cli_call(engine, observer, "probe", data={"destination": origin, "stage": stage, "control": "tls-only-p256"})
                rejected = cli_call(engine, observer, "probe", data={"destination": origin, "stage": stage, "control": "tls-only-x25519"})
                lab.require(positive["leafSHA256"] == measured["leafSHA256"] and positive["status"] == 0 and
                            positive["bytes"] == 0 and positive["runtimeTransport"]["tls"] == "TLS 1.3" and
                            positive["runtimeTransport"]["alpn"] == "http/1.1" and
                            rejected["rejected"] == "tls-only-x25519",
                            "archive configured P-256 restriction did not survive actual negotiation")
                result["originGroupControl"] = {"p256Accepted": positive["runtimeTransport"],
                                                "x25519Rejected": rejected["serverError"]}
        results.append(result)
    lab.require(results[0]["actual"]["address"] == results[1]["actual"]["address"], "two names did not reach the same actual socket")
    for control in ("missing-sni", "unknown-sni"):
        row = cycle["routes"][0]
        target = {"role": "edge", "dns": row["dns"], "credential": filtered(credentials[row["sourceFrontLeaf"]])}
        proof = cli_call(engine, observer, "probe", data={"destination": target, "stage": stage, "control": control})
        lab.require(proof["rejected"] == control, "missing server-side SNI rejection")
        results[0]["controls"][control] = proof["serverError"]
    report["rounds"].append({"stage": stage, "channels": results})


def finish(engine, state, plan, report, context):
    credentials, listeners, _ = context
    before, after = report["rounds"]
    equality = lambda rows: rows[0]["actual"]["leafSHA256"] == rows[1]["actual"]["leafSHA256"]
    lab.require(equality(before["channels"]) == (
        plan["rounds"][0]["routes"][0]["sourceFrontLeaf"] == plan["rounds"][0]["routes"][1]["sourceFrontLeaf"]
    ) and equality(after["channels"]) == (
        plan["rounds"][1]["routes"][0]["sourceFrontLeaf"] == plan["rounds"][1]["routes"][1]["sourceFrontLeaf"]
    ), "actual SNI leaf relationship differs across rounds")
    histories = {role: cli_call(engine, lab.resource(state, role), "traffic") for role in SITE_ROLES}
    for cycle in plan["rounds"]:
        stage = cycle["stage"]
        for row in cycle["routes"]:
            edge_calls = [event for event in histories["edge"] if event["stage"] == stage and
                          event["dns"] == row["dns"] and event["status"] == 200]
            origin_calls = [event for event in histories[row["originRole"]] if event["stage"] == stage]
            lab.require(len(edge_calls) == 1 and edge_calls[0]["packetSHA256"] == row["packetSHA256"],
                        "edge-side independent event did not match")
            if row["effectivePolicy"] == "cached":
                lab.require(not origin_calls and edge_calls[0].get("upstream") is None,
                            "cached archive unexpectedly reached an origin")
            else:
                upstream = edge_calls[0].get("upstream")
                expected = credentials[row["sourceOriginLeaf"]]["leafSHA256"]
                lab.require(len(origin_calls) == 1 and origin_calls[0]["dns"] == row["originDNS"] and
                            origin_calls[0]["packetSHA256"] == row["packetSHA256"] and
                            upstream and upstream["leafSHA256"] == expected and
                            upstream["packetSHA256"] == row["packetSHA256"], "origin TLS or file identity differs")
    report["traffic"] = histories
    report["sameBoundListener"] = all(settled_listener(engine, lab.resource(state, role)) == witness
                                      for role, witness in listeners.items())
    lab.require(report["sameBoundListener"], "listener identity changed")

