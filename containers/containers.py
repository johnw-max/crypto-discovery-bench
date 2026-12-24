"""Prepare and run independent Linux institutions using public synthetic source and fresh observations."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

import channels
import estate
import handoff
import lab
import services
import profile_source
from lifecycle import FixedEngine, configure_images, remove_owned

VALID = [f"{group}{slot:02d}" for group in "FCTMHPRL" for slot in range(1, 5)]
EXISTING_CHANNEL_ROLES = ("edge", "origin-1", "origin-2", "sni-observer")


def binding_roots(root, observed):
    root, observed = root.resolve(strict=True), observed.resolve(strict=True)
    if not (root / "institutions").is_dir():
        root = (root / "environments").resolve(strict=True)
    if (observed / "observed").is_dir() and not any((observed / tag / "files.json").is_file() for tag in VALID):
        observed = (observed / "observed").resolve(strict=True)
    return root, observed


def bind_business_leaves(core, observed, tag):
    path = (observed / tag).resolve(strict=True)
    pins = lab.read_json(path / "files.json")
    for step in core["rounds"]:
        stage = step["stage"]
        original = json.loads(lab.checked_file(path, f"round-{stage}/scope.json", pins, 1 << 20))
        lab.require(original["phase"] == stage, "wrong source endpoint round")
        identities = {}
        for target in original["targets"]:
            if target["alias"] not in ("dispatch", "handoff"):
                continue
            role, participant = ("publisher", "publisher") if target["alias"] == "dispatch" else ("relay", "receiver")
            lab.require(role not in identities and target["node"] == core["participants"][participant]["sourceRole"],
                        "ambiguous or mismatched source handoff endpoint")
            lab.require(lab.DIGEST.fullmatch(target["der"]), "invalid source business leaf")
            identities[role] = {"sourceLeaf": target["der"],
                                "sourceEndpoint": lab.endpoint_identity(target["node"], target["dns"], target["port"])}
        lab.require(set(identities) == {item["role"] for item in step["profiles"]},
                    "sealed source listeners differ from handoff plan")
        for item in step["profiles"]:
            item.update(identities[item["role"]])


def verify_source_endpoints(case_path, plan, nodes, sites, graph):
    """Compare prepared routes against sealed source observations, not the generated target list."""
    import remote_scope
    manifest = lab.read_json(case_path / "files.json")
    def key(node, dns, port):
        v = lab.endpoint_identity(node, dns, port)
        return v["node"], v["dns"], v["port"]
    for round_scope in remote_scope.expected(plan, nodes, sites, graph)["rounds"]:
        stage = round_scope["stage"]
        source = json.loads(lab.checked_file(case_path, f"round-{stage}/scope.json", manifest, 1 << 20))
        lab.require(source["phase"] == stage, "source endpoint round changed")
        sampled = [key(t["node"], t["dns"], t["port"]) for t in source["targets"]]
        lab.require(len(sampled) == len(set(sampled)), "duplicate sealed source endpoint")
        expected = set(sampled)
        if sites:
            # A live archive front route can be independently read back even when not sampled.
            # Bind the original readback coordinates, separately from the collection window.
            readback = json.loads(lab.checked_file(case_path, f"round-{stage}/technical/readback.json", manifest, 2 << 20))
            lab.require(readback["stage"] == stage, "archive source round changed")
            routes = sites["rounds"][stage-1]["routes"]
            lab.require(len(routes) == len(readback["routes"]), "archive source route count changed")
            for route, observed in zip(routes, readback["routes"]):
                for side, node in (("peer", route["sourceNode"]), ("upstream", route["originNode"])):
                    endpoint = observed[side]
                    expected.add(key(node, endpoint["dns"], endpoint["port"]))
        actual = []
        for endpoint in round_scope["network"]:
            identity = lab.validate_endpoint_identity(endpoint.get("sourceEndpoint"))
            actual.append(key(identity["node"], identity["dns"], identity["port"]))
        lab.require(len(actual) == len(set(actual)) and set(actual) == expected,
                    f"source endpoint closure differs in round {stage}: missing {sorted(expected-set(actual))}, unexpected {sorted(set(actual)-expected)}")


def align_nodes(roles, channels_plan):
    special = {}
    if channels_plan is not None:
        for cycle in channels_plan["rounds"]:
            for row in cycle["routes"]:
                special[row["sourceNode"]] = "edge"
                special[row["originNode"]] = row["originRole"]
    attached = {}
    for role, descriptor in roles["nodes"].items():
        descriptor.pop("listenerRole", None)
        node = descriptor["sourceNode"]
        actual = special.get(node, role)
        if node in special:
            # These exact Windows SNI roles are served by the corresponding live application, once.
            for index, data in enumerate(descriptor["rounds"]):
                if data is not None:
                    cycle = channels_plan["rounds"][index]
                    owned = {row["dns"] for row in cycle["routes"] if row["sourceNode"] == node}
                    owned.update(row["originDNS"] for row in cycle["routes"] if row["originNode"] == node)
                    data["endpoints"] = [service for service in data["endpoints"] if service["dns"] not in owned]
            descriptor["ports"] = sorted({service["port"] for data in descriptor["rounds"] if data is not None
                                          for service in data["endpoints"]})
            descriptor["lan"] = bool(descriptor["ports"])
        lab.require(actual not in attached, "source node mapped to two container identities")
        attached[actual] = descriptor
    return attached


def prepare(args):
    root, observed = binding_roots(args.root, args.observed)
    cases = VALID if args.case == "all" else [args.case]
    lab.require(all(case in VALID for case in cases), "unknown institution selection")
    output = lab.distinct_destination(args.out, (root, observed, lab.KIT))
    go = Path(args.go).resolve(strict=True)
    source_pins_map = lab.source_manifest(root)
    inputs = []
    for tag in cases:
        plan, index, documents = lab.source_case(root, observed, tag)
        bind_business_leaves(plan, observed, tag)
        has_channels = f"institutions/{tag}/channels.json" in source_pins_map
        graph = services.graph_source(root, observed, tag, source_pins_map)
        inputs.append((tag, plan, index, documents, has_channels, graph))
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".institutions-build-", dir=output.parent) as scratch:
        temp = Path(scratch)
        installed = temp / "prepared"
        installed.mkdir()
        deployed_pins = profile_source.for_cases(root, observed, cases, source_pins_map, temp)
        role = lab.build(go, lab.KIT / "role.go", temp / "lab", args.arch, temp)
        node = lab.build(go, lab.KIT / "estate.go", temp / "estate", args.arch, temp)
        shared = {"lab": role, "estate": node, "etc/passwd": b"fixture:x:65532:65532:Synthetic fixture:/work:/nonexistent\n",
                  "etc/group": b"fixture:x:65532:\n"}
        if any(item[4] for item in inputs):
            shared["site"] = lab.build(go, lab.KIT / "site.go", temp / "site", args.arch, temp)
        if any(item[5] is not None for item in inputs):
            source = lab.KIT / "graph.go"
            shared["graph"] = lab.build(go, source, temp / "graph", args.arch, temp)
            graph_verifier = temp / ("graph-check.exe" if os.name == "nt" else "graph-check")
            lab.go_build(go, source, graph_verifier, temp)
        for tag, plan, index, documents, sites, graph in inputs:
            here = installed / tag if len(inputs) > 1 else installed
            here.mkdir(exist_ok=True)
            source = temp / "main.go"
            source.write_bytes(index)
            native = lab.build(go, source, temp / "index", args.arch, temp)
            binaries = {key: value for key, value in shared.items()
                        if (key != "site" or sites) and (key != "graph" or graph is not None)}
            plan.update({
                "arch": args.arch, "roleELFSHA256": lab.sha(role), "elfSHA256": lab.sha(native),
                "runnerBins": {key: lab.sha(binaries[key]) for key in ("estate", "site", "graph") if key in binaries},
                "runtimeTarSHA256": lab.tar(here / "role.tar", binaries),
                "receiverTarSHA256": lab.tar(here / "receiver.tar", {**binaries, "index": native}),
            })
            for number, document in enumerate(documents, 1):
                (here / f"round-{number}.json").write_bytes(document)
            lab.record(here / "plan.json", plan)
            archive_plan = channels.plan_source(root, observed, here) if sites else None
            node_plan = estate.inputs(observed / tag, plan, deployed_pins[tag], graph, source_root=root, source_manifest=source_pins_map)
            node_plan["nodes"] = align_nodes(node_plan, archive_plan)
            estate.validate_profiles(node_plan["nodes"])
            services.bind_roles(graph, node_plan["nodes"])
            if graph is not None:
                graph["corePlanSHA256"] = lab.sha((here / "plan.json").read_bytes())
                graph["offlineVerification"] = services.verify_preparation(graph_verifier, graph)
                lab.record(here / "service-graph.json", graph)
            if archive_plan is not None:
                lab.record(here / "channels.json", archive_plan)
            lab.record(here / "estate.json", node_plan)
            verify_source_endpoints(observed / tag, plan, node_plan, archive_plan, graph)
            lab.record(here / "bindings.json", {
                name: lab.sha((here / name).read_bytes())
                for name in ("plan.json", "estate.json", "channels.json", "service-graph.json") if (here / name).is_file()
            })
            check_here(here)
        installed.rename(output)
    print(f"{len(inputs)} institution(s) prepared for Linux {args.arch}; Docker was not invoked")


def check_here(path):
    bindings = lab.read_json(path / "bindings.json")
    lab.require({"plan.json", "estate.json"} <= set(bindings) <=
                {"plan.json", "estate.json", "channels.json", "service-graph.json"},
                "prepared case bindings incomplete")
    for name, digest in bindings.items():
        lab.require(lab.sha((path / name).read_bytes()) == digest, f"prepared metadata changed: {name}")
    plan, docs = lab.prepared(path)
    nodes = lab.read_json(path / "estate.json")
    estate.validate_profiles(nodes["nodes"])
    sites = lab.read_json(path / "channels.json") if "channels.json" in bindings else None
    lab.require(nodes["case"] == plan["case"] and (("site" in plan["runnerBins"]) == (sites is not None)),
                "role plan differs from prepared case")
    if sites:
        lab.require(sites["case"] == plan["case"] and sites["corePlanSHA256"] == bindings["plan.json"],
                    "archive plan is not bound to the core")
    graph = lab.read_json(path / "service-graph.json") if "service-graph.json" in bindings else None
    lab.require(("graph" in plan["runnerBins"]) == (graph is not None), "service runner binding differs")
    if graph is not None:
        lab.require(graph["case"] == plan["case"] and graph["corePlanSHA256"] == bindings["plan.json"],
                    "signed service graph is not bound to the core")
        services.bind_roles(graph, nodes["nodes"])
        services.validate_tls_profiles(graph)
    return plan, docs, nodes, sites, graph


def select(path, case):
    if (path / "bindings.json").is_file():
        actual = lab.read_json(path / "plan.json")["case"]
        lab.require(case in ("all", actual), "prepared case differs from selection")
        return [path]
    cases = VALID if case == "all" else [case]
    lab.require(all(tag in VALID and (path / tag / "bindings.json").is_file() for tag in cases), "prepared batch incomplete")
    return [path / tag for tag in cases]


def run_case(engine, folder, dest, pause=False, access_scope=False):
    plan, docs, nodes, sites, graph = check_here(folder)
    if access_scope:
        import remote_scope
        remote_scope.expected(plan, nodes, sites, graph, require_source=True)
    descriptors = nodes["nodes"]
    if hasattr(engine,"access") and engine.roles:
        eligible={r for r,d in descriptors.items() if any(x and x["files"] for x in d["rounds"])}
        lab.require(engine.roles.issubset(eligible),"selected access role has no materialized files in either round")
    active = set(plan["participants"]) | set(EXISTING_CHANNEL_ROLES if sites is not None else ())
    state = {
        "prefix": "fixture-" + uuid.uuid4().hex[:16], "context": engine.context,
        "preparedBindingsSHA256":lab.sha((folder/"bindings.json").read_bytes()),
        "roles": sorted(set(plan["participants"]) | {"issuer"}),
        "nativeHosts": {role: descriptor["sourceNode"] for role, descriptor in descriptors.items()},
        "estateRoles": sorted((set(descriptors) - active) |
                              ({"observer"} if any(node["lan"] for node in descriptors.values()) else set()) |
                              (set(EXISTING_CHANNEL_ROLES) if sites is not None else set()) |
                              ({services.OBSERVER} if graph is not None else set())),
    }
    configure_images(state)
    dest.mkdir(parents=True, exist_ok=False)
    engine.bind(state, dest / "state.json")
    lab.record(dest / "state.json", state)
    evidence = {
        "case": plan["case"], "status": "running", "handoff": {"roles": {}, "rounds": []},
        "estate": {"containers": {}, "rounds": [], "omittedNodes": nodes["omittedNodes"],
                   "unmaterialized": nodes["unmaterialized"]},
        "channels": {"archiveRoles": {}, "rounds": []} if sites else None,
        "serviceGraph": {"rounds": [], "sourceGraphSHA256": graph["sourceGraphSHA256"],
                         "execution": "signed transactions verified, source JavaScript not recomputed"}
                        if graph is not None else None,
        "preparedBindingsSHA256": lab.sha((folder / "bindings.json").read_bytes()),
    }
    receipt = dest / "receipt.json"
    lab.record(receipt, evidence)
    try:
        original = handoff.start(engine, state, folder, plan, evidence["handoff"])
        image = evidence["handoff"]["images"]["role"]
        virtual = channels.start(engine, state, sites, image, evidence["channels"]) if sites else None
        estate.start(engine, state, descriptors, image, active, evidence["estate"])
        graph_credentials = None
        if graph is not None:
            evidence["serviceGraph"]["observer"] = services.observer_start(engine, state, image)
            graph_credentials = services.issue_tls(engine, state, graph, evidence["serviceGraph"])
        for stage in (1, 2):
            closures = estate.advance(engine, state, descriptors, stage, evidence["estate"])
            if virtual is not None:
                channels.advance(engine, state, sites, evidence["channels"], virtual, stage)
            if graph is not None:
                graph_closures = services.advance(engine, state, graph, stage, evidence["serviceGraph"], graph_credentials)
            handoff.advance(engine, state, plan, docs, evidence["handoff"], original, stage)
            if pause:
                evidence["checkpoint"] = {"stage": stage, "status": "ready"}
                scope_path = dest / f"scope-round-{stage}.json"
                opened = {}
                try:
                    if access_scope:
                        import remote_scope
                        current = remote_scope.expected(plan, nodes, sites, graph)["rounds"][stage-1]
                        if hasattr(engine, "access"):
                            for n in current["nodes"]:
                                if n["fileRoot"] and engine.selected(n["role"]):
                                    opened[n["role"]] = engine.access(n["role"], "open")
                        scope = remote_scope.observed(plan, nodes, sites, graph, evidence, engine, state, stage, opened)
                        if hasattr(engine, "tls"):
                            probes = engine.tls(scope["network"])
                            lab.require(len(probes) == len(scope["network"]), "independent probe coverage changed")
                            for endpoint, probe in zip(scope["network"], probes):
                                lab.require(all(endpoint[k] == probe[k] for k in ("role","address","port","sni")), "probe scope changed")
                                lab.require(not probe.get("error"), "independent scoped TLS handshake failed: " + str(probe.get("error")))
                                expected_leaf = endpoint["runtimeLeafSHA256"]
                                lab.require(not expected_leaf or expected_leaf == probe["leafSHA256"], "runtime TLS fingerprint mismatch")
                                endpoint.update({"independentTLS":probe, "runtimeLeafSHA256":probe["leafSHA256"],
                                                 "observation":"independent-runtime-handshake"})
                        lab.record(scope_path, scope)
                        historical_scope = dest / f"scope-round-{stage}.ready.json"
                        lab.record(historical_scope,scope)
                        evidence["checkpoint"]["scopeManifest"] = scope_path.name
                        evidence["checkpoint"]["scopeManifestSHA256"] = lab.sha(scope_path.read_bytes())
                        evidence.setdefault("scopeManifests",[]).append({"stage":stage,"readySnapshot":historical_scope.name,
                            "readySHA256":lab.sha(historical_scope.read_bytes()),"status":"open"})
                        remote_scope.publish_target(scope_path,stage,evidence)
                    lab.record(receipt, evidence)
                    command = "next" if stage == 1 else "finish"
                    print(f'READY {plan["case"]} {stage} (type {command})', flush=True)
                    try:
                        signal = input().strip()
                    except EOFError as exc:
                        raise ValueError("checkpoint closed") from exc
                    lab.require(signal == command, "checkpoint cancelled")
                    evidence.setdefault("acknowledgements", []).append(stage)
                finally:
                    closure_errors={};access_closures={}
                    for role in opened:
                        try:
                            access_closures[role]=engine.access(role, "close")
                        except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
                            closure_errors[role]=str(error)
                    if scope_path.is_file():
                        import remote_scope
                        for record in evidence.get("scopeManifests",[]):
                            if record["stage"]==stage:record["accessClosureReceipts"]=access_closures
                        remote_scope.close_checkpoint(scope_path,evidence,stage,closure_errors)
                    lab.require(not closure_errors, "authorized access closure could not be verified; cleanup follows")
                # Check approved material was not altered by an authorized scanner.
                if opened:
                    for n in evidence["estate"]["rounds"][stage-1]["nodes"]:
                        if n["role"] not in opened: continue
                        actual = json.loads(engine.call("exec", "-i", lab.resource(state,n["role"]),"/estate","file-check",stage))
                        lab.require(actual["manifestSHA256"] == n["manifestSHA256"] and actual["files"] == n["files"],
                                    "fixture artifact changed after external access")
                del evidence["checkpoint"]
            if graph is not None:
                services.finish_round(engine, state, graph, stage, graph_closures)
            estate.finish_round(engine, stage, closures)
            handoff.finish_round(engine, state, plan, stage, evidence["handoff"])
            lab.record(receipt, evidence)
        if virtual is not None:
            channels.finish(engine, state, sites, evidence["channels"], virtual)
        evidence["status"] = "completed"
    except KeyboardInterrupt:
        evidence.pop("checkpoint", None)
        evidence["status"] = "interrupted"
        raise
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
        evidence.pop("checkpoint", None)
        evidence["status"] = "failed"
        evidence["error"] = str(error)
        raise
    finally:
        try:
            if access_scope:
                import remote_scope
                for stage in (1,2):
                    current=dest/f"scope-round-{stage}.json"
                    if current.is_file() and lab.read_json(current).get("status")=="ready-local-checkpoint":
                        remote_scope.close_checkpoint(current,evidence,stage,{"checkpoint":"run interrupted before closure"})
        except (ValueError, OSError, KeyError) as error:
            evidence["scopeClosureError"]=str(error)
        try:
            evidence["cleanup"] = remove_owned(engine, state)
        except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
            evidence["status"] = "cleanup-required"
            evidence["cleanupError"] = str(error)
            raise
        finally:
            lab.record(receipt, evidence)
    print(f'{plan["case"]}: verified live institution and exact image cleanup')


def run(args):
    path = args.prepared.resolve(strict=True)
    selected = select(path, args.case)
    lab.require(not args.pause or len(selected) == 1, "choose one case for live checkpoints")
    output = lab.distinct_destination(args.out, (path, lab.KIT))
    access = bool(args.access_base or args.access_base_id or args.access_public_key)
    lab.require(not (access or args.scope) or (args.pause and len(selected) == 1), "scope / SSH access requires one paused institution")
    if access:
        lab.require(args.access_base and args.access_base_id and args.access_public_key, "SSH requires explicit trusted base reference, exact image ID and public key")
        from remote_access import AccessEngine
        engine = AccessEngine(args.docker,args.context,args.access_base,args.access_base_id,args.access_public_key,args.access_subnet,args.access_role)
    else:
        lab.require(not args.access_role, "access roles require access profile")
        if args.access_subnet:
            lab.require(args.scope and args.pause,"explicit subnet requires a single paused scope run")
            from remote_access import ScopedEngine
            engine=ScopedEngine(args.docker,args.context,args.access_subnet)
        else:
            engine = FixedEngine(args.docker, args.context)
    errors = []
    for case in selected:
        tag = lab.read_json(case / "plan.json")["case"]
        try:
            run_case(engine, case, output / tag if len(selected) > 1 else output, pause=args.pause, access_scope=args.scope or access)
        except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
            errors.append(f"{tag}: {error}")
    lab.require(not errors, "; ".join(errors))


def verify(args):
    path = args.prepared.resolve(strict=True)
    selected = select(path, args.case)
    for case in selected:
        plan, _, _, _, _ = check_here(case)
        print(f'{plan["case"]}: prepared artifact bindings verified')


def stop(args):
    root = args.out.resolve(strict=True)
    if (root / "state.json").is_file():
        locations = [root]
    else:
        locations = sorted(path for path in root.iterdir() if path.is_dir() and (path / "state.json").is_file())
    lab.require(locations, "no fixture cleanup state")
    engine = lab.Engine(args.docker, args.context)
    for location in locations:
        state = lab.read_json(location / "state.json")
        lab.require(state["context"] == args.context, "cleanup context differs from original")
        receipt = lab.read_json(location / "receipt.json")
        import remote_scope
        for stage in (1,2):
            current=location/f"scope-round-{stage}.json"
            if current.is_file() and lab.read_json(current).get("status")=="ready-local-checkpoint":
                remote_scope.close_checkpoint(current,receipt,stage,{"checkpoint":"manual cleanup after interruption"})
        # Record that the checkpoint is no longer valid before removing resources.
        lab.record(location/"receipt.json",receipt)
        receipt["manualCleanup"] = remove_owned(engine, state)
        lab.record(location / "receipt.json", receipt)
        print(f'{receipt["case"]}: owned containers, network and exact images removed')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(required=True)
    forward = sub.add_parser("prepare", help="compile and bind locally without Docker")
    for name in ("root", "observed", "out"):
        forward.add_argument(f"--{name}", type=Path, required=True)
    forward.add_argument("--go", required=True)
    forward.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    forward.set_defaults(handler=prepare)
    valid = sub.add_parser("verify", help="verify the prepared bundle without Docker")
    valid.add_argument("--prepared", type=Path, required=True)
    valid.set_defaults(handler=verify)
    live = sub.add_parser("run", help="run a prepared case or batch in an explicit local context")
    live.add_argument("--prepared", type=Path, required=True)
    live.add_argument("--pause", action="store_true", help="hold one institution open at each ready checkpoint")
    live.add_argument("--scope", action="store_true", help="emit current round product-neutral scope and runtime binding at each paused checkpoint")
    live.add_argument("--access-base", help="explicitly trusted local SSH tool image reference")
    live.add_argument("--access-base-id", help="exact sha256 image ID for the trusted local SSH tool image")
    live.add_argument("--access-public-key", type=Path, help="authorized scanner's single OpenSSH PUBLIC key file (optional profile)")
    live.add_argument("--access-role", action="append", help="optional exact runtime role; repeat to bound SSH authorization (default all materialized roles)")
    live.add_argument("--subnet","--access-subnet",dest="access_subnet",help="dedicated non-overlapping private /24 to /26 CIDR for a paused scope run")
    live.set_defaults(handler=run)
    reset = sub.add_parser("stop", help="remove only resources recorded for an interrupted run")
    reset.set_defaults(handler=stop)
    for command in (forward, valid, live):
        command.add_argument("--case", default="all")
    for command in (live, reset):
        command.add_argument("--context", default="default")
        command.add_argument("--docker", default="docker")
        command.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    try:
        args.handler(args)
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
        cli.exit(1, f"Institution stopped: {error}\n")


if __name__ == "__main__":
    main()

