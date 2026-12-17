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
        identities = {}
        for target in original["targets"]:
            if target["alias"] == "dispatch" and target["node"] == core["participants"]["publisher"]["sourceRole"]:
                identities["publisher"] = target["der"]
            elif target["alias"] == "handoff" and target["node"] == core["participants"]["receiver"]["sourceRole"]:
                identities["relay"] = target["der"]
        for item in step["profiles"]:
            leaf = identities.get(item["role"])
            if leaf is not None:
                lab.require(lab.DIGEST.fullmatch(leaf), "invalid source business leaf")
                item["sourceLeaf"] = leaf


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
            node_plan = estate.inputs(observed / tag, plan, set(source_pins_map.values()), graph)
            node_plan["nodes"] = align_nodes(node_plan, archive_plan)
            services.bind_roles(graph, node_plan["nodes"])
            if graph is not None:
                graph["corePlanSHA256"] = lab.sha((here / "plan.json").read_bytes())
                graph["offlineVerification"] = services.verify_preparation(graph_verifier, graph)
                lab.record(here / "service-graph.json", graph)
            if archive_plan is not None:
                lab.record(here / "channels.json", archive_plan)
            lab.record(here / "estate.json", node_plan)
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
    return plan, docs, nodes, sites, graph


def select(path, case):
    if (path / "bindings.json").is_file():
        actual = lab.read_json(path / "plan.json")["case"]
        lab.require(case in ("all", actual), "prepared case differs from selection")
        return [path]
    cases = VALID if case == "all" else [case]
    lab.require(all(tag in VALID and (path / tag / "bindings.json").is_file() for tag in cases), "prepared batch incomplete")
    return [path / tag for tag in cases]


def run_case(engine, folder, dest, pause=False):
    plan, docs, nodes, sites, graph = check_here(folder)
    descriptors = nodes["nodes"]
    active = set(plan["participants"]) | set(EXISTING_CHANNEL_ROLES if sites is not None else ())
    state = {
        "prefix": "fixture-" + uuid.uuid4().hex[:16], "context": engine.context,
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
        if graph is not None:
            evidence["serviceGraph"]["observer"] = services.observer_start(engine, state, image)
        for stage in (1, 2):
            closures = estate.advance(engine, state, descriptors, stage, evidence["estate"])
            if virtual is not None:
                channels.advance(engine, state, sites, evidence["channels"], virtual, stage)
            if graph is not None:
                graph_closures = services.advance(engine, state, graph, stage, evidence["serviceGraph"])
            handoff.advance(engine, state, plan, docs, evidence["handoff"], original, stage)
            if pause:
                evidence["checkpoint"] = {"stage": stage, "status": "ready"}
                lab.record(receipt, evidence)
                command = "next" if stage == 1 else "finish"
                print(f'READY {plan["case"]} {stage} (type {command})', flush=True)
                try:
                    signal = input().strip()
                except EOFError as exc:
                    raise ValueError("checkpoint closed") from exc
                lab.require(signal == command, "checkpoint cancelled")
                evidence.setdefault("acknowledgements", []).append(stage)
                del evidence["checkpoint"]
            if graph is not None:
                services.finish_round(engine, state, graph, stage, graph_closures)
            estate.finish_round(engine, stage, closures)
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
    engine = FixedEngine(args.docker, args.context)
    errors = []
    for case in selected:
        tag = lab.read_json(case / "plan.json")["case"]
        try:
            run_case(engine, case, output / tag if len(selected) > 1 else output, pause=args.pause)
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

