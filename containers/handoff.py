"""Run signed business rounds on the same isolated bridge as the other roles."""
import base64
import json
import re
from lab import (
    LABEL, ROLES, detached, dump, flags, hostname, inspect_role, public_tls, require, resource, sha, validate_result, wait_ready,
)


def start(engine, state, prepared_dir, plan, receipt):
    prefix = state["prefix"]
    architecture = json.loads(engine.call("info", "--format", "{{json .Architecture}}"))
    expected_arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(architecture)
    require(expected_arch == plan["arch"], "fixture ELF architecture differs from the local engine")
    images = {}
    for name in ("role", "receiver"):
        image = engine.call("image", "import", "--change", f"LABEL {LABEL}={prefix}", prepared_dir / f"{name}.tar")
        image_id = image.decode().strip()
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", image_id), "unknown imported image id")
        images[name] = image_id
    engine.call("network", "create", "--driver", "bridge", "--internal", "--label", f"{LABEL}={prefix}", prefix)
    network = engine.info("network", prefix)
    require(network["Internal"] and network["Driver"] == "bridge" and network["Labels"].get(LABEL) == prefix,
            "dedicated network verification failed")
    receipt["network"] = {"id": network["Id"], "name": prefix, "internal": True, "driver": "bridge"}
    receipt["images"] = images
    deployment = prefix
    for role in plan["participants"]:
        image = images["receiver" if role == "receiver" else "role"]
        engine.call("run", "-d", *flags(prefix, deployment, role, hostname=hostname(state, role)), image, "idle")
        receipt["roles"][role] = inspect_role(engine, state, role, deployment, image)
    require(len({info["id"] for info in receipt["roles"].values()}) == len(receipt["roles"]),
            "role containers are not independent")
    require(all(info["sandbox"] for info in receipt["roles"].values()) and
            len({info["sandbox"] for info in receipt["roles"].values()}) == len(receipt["roles"]),
            "role network namespaces are not independent")
    publisher, receiver, relay = [resource(state, role) for role in ROLES]
    public = json.loads(engine.role(publisher, "signer"))["public"]
    receipt["signer"] = {"algorithm": "Ed25519", "publicSHA256": sha(base64.b64decode(public, validate=True))}
    measured = json.loads(engine.role(receiver, "measure"))
    require(measured["elfSHA256"] == plan["elfSHA256"], "receiver executable failed image binding")
    receipt["receiverELF"] = measured
    receipt["negativeBinary"] = json.loads(engine.role(receiver, "negative-binary"))
    specs = [item for cycle in plan["rounds"] for item in cycle["profiles"]]
    credentials = iter(json.loads(engine.call("run", "--rm", "-i", *flags(prefix, "none", "issuer"),
                                              images["role"], "certs", raw=dump(specs)))) if specs else iter(())
    return (publisher, receiver, relay, public, credentials)


def advance(engine, state, plan, docs, receipt, context, selected):
    publisher, receiver, relay, public, credentials = context
    planned, doc = plan["rounds"][selected-1], docs[selected-1]
    stage = planned["stage"]
    content = json.loads(engine.role(publisher, "send", stage, raw=doc))
    require(content["sha256"] == planned["sha256"], "publisher changed input bytes")
    config = {"stage": stage, "sender": plan["participants"]["publisher"]["sourceRole"],
              "sha256": planned["sha256"], "public": public, "signature": content["signature"],
              "elfSHA256": plan["elfSHA256"]}
    evidence = {"round": stage, "route": planned["destination"], "negative": {}}
    if stage == 2:
        old = docs[0]
        stale_config = {**config, "sha256": sha(old), "payload": base64.b64encode(old).decode()}
        evidence["negative"]["staleRound"] = json.loads(
            engine.role(receiver, "negative-stage", stage, raw=dump(stale_config))
        )
    probe_doc = {**config, "payload": base64.b64encode(doc).decode()}
    evidence["negative"]["signature"] = json.loads(
        engine.role(receiver, "negative-signature", stage, raw=dump(probe_doc))
    )
    if planned["destination"] == "file":
        raw = engine.role(publisher, "emit", stage)
        require(raw == doc, "file sender changed the document")
        payload = dump({**config, "payload": base64.b64encode(raw).decode()})
        result = json.loads(engine.role(receiver, "file", stage, raw=payload))
        evidence["fileChannel"] = "fixed local Docker exec pipe, no listener"
    else:
        certs = {item["role"]: next(credentials) for item in planned["profiles"]}
        network_inputs = {key: value for key, value in config.items() if key != "signature"}
        publisher_cfg = dump({**network_inputs, "role": "publisher", "tls": certs["publisher"]})
        engine.role(publisher, "configure", stage, raw=publisher_cfg)
        detached(engine, publisher, stage)
        direct = {**network_inputs, "peer": "publisher", "tls": public_tls(certs["publisher"])}
        evidence["publisherReady"] = wait_ready(engine, receiver, direct)
        wanted = planned["destination"]
        final = direct
        if "relay" in certs:
            cfg = dump({**network_inputs, "role": "relay", "tls": certs["relay"],
                        "upstream": public_tls(certs["publisher"]), "relayDisabled": wanted != "relay"})
            engine.role(relay, "configure", stage, raw=cfg)
            detached(engine, relay, stage)
            relay_target = {**network_inputs, "peer": "relay", "tls": public_tls(certs["relay"])}
            evidence["relayReady"] = wait_ready(engine, receiver, relay_target)
            if wanted == "relay":
                final = relay_target
            else:
                evidence["negative"]["relayForwardingDisabled"] = json.loads(
                    engine.role(receiver, "negative-route", stage, raw=dump(relay_target)))
        payload = dump(final)
        for control in ("negative-name", "negative-pin", "negative-path"):
            evidence["negative"][control] = json.loads(engine.role(receiver, control, stage, raw=payload))
        result = json.loads(engine.role(receiver, "retrieve", stage, raw=payload))
        if wanted == "relay":
            evidence["relayUpstream"] = json.loads(engine.role(relay, "upstream", stage))
            require(evidence["relayUpstream"]["leafSHA256"] == certs["publisher"]["leafSHA256"] and
                    evidence["relayUpstream"]["bodySHA256"] == planned["sha256"], "relay upstream not verified")
        require(result["transport"]["leafSHA256"] == certs[wanted]["leafSHA256"], "target leaf differs")
        evidence["signatureSource"] = "verified signature from the received TLS response"
        root_leaves = {item["role"]: item.get("sourceLeaf") for item in planned["profiles"]}
        if {"publisher", "relay"}.issubset(certs) and all(root_leaves.values()):
            require((root_leaves["publisher"] == root_leaves["relay"]) ==
                    (certs["publisher"]["leafSHA256"] == certs["relay"]["leafSHA256"]),
                    "source publisher/relay leaf equality changed")
        evidence["certificates"] = {
            role: {key: cert[key] for key in ("leafSHA256", "issuerSHA256", "spkiSHA256")}
            for role, cert in certs.items()
        }
    validate_result(result, stage, planned, plan["elfSHA256"])
    evidence["receiver"] = result
    receipt["rounds"].append(evidence)
    return evidence



def finish_round(engine, state, plan, stage, receipt):
    """Close the actual handoff listeners before exposing another collection round."""
    profiles = plan["rounds"][stage-1]["profiles"]
    # A previously sealed bundle can still be inspected without claiming new source identity.
    if not profiles or not all("sourceEndpoint" in item for item in profiles):
        return
    closed = {}
    for item in profiles:
        role = item["role"]
        result = json.loads(engine.role(resource(state, role), "close", stage))
        require(result == {"closed": True}, "handoff listener closure failed")
        closed[role] = result
    receipt["rounds"][stage-1]["listenerClosures"] = closed
