"""Scope manifests from validated prepared inputs and a real runner checkpoint.
Only estate-sealed files are in the SSH file profile. The benchmark's
internal transport bookkeeping and toolchain are not business materials.
"""
import json
import ipaddress
import re
from pathlib import Path
import lab

ACCESS_PORT=2222
EXCLUDED = {
    "ports": [ACCESS_PORT],
    "paths": ["/run/fixture-access", "/tmp", "/usr", "/etc", "/home/fixture",
              "/lab", "/estate", "/site", "/graph", "/index",
              "/work/estate/other-rounds", "/work/graph", "/work/site"],
    "rule": "Access infrastructure, runner internals and other round material are not in the declared business scan scope.",
}
ROLE = re.compile(r"(?:publisher|receiver|relay|edge|origin-[12]|node-[0-9]{2}|service-[0-9]{2})")

def expected(plan, nodes, sites=None, graph=None):
    result={"schema":1,"case":plan["case"],"architecture":plan["arch"],"status":"planned-not-observed",
            "profiles":{"static-artifacts":{"input":"prepared/estate.json","selection":"current round artifactRef and sha256"},"network-observation":{"selection":"exact address/name, SNI and port; no CIDR sweep"},"optional-authorized-host":{"transport":"ssh","authorizedPublicKeyRequired":True,"account":"fixture","port":ACCESS_PORT,"selection":"current listed roots, repositories and files"}},
            "harnessExclusions":EXCLUDED,"omittedNodes":nodes["omittedNodes"],
            "unmaterialized":nodes["unmaterialized"],"rounds":[]}
    for stage in (1,2):
        item={"stage":stage,"nodes":[],"network":[]}
        for role,desc in sorted(nodes["nodes"].items()):
            lab.require(ROLE.fullmatch(role), "unexpected scope role")
            phase=desc["rounds"][stage-1]
            if phase is None: continue
            root=f"/work/estate/{stage}/files"
            files=[{"path":f'{root}/{f["path"]}',"sha256":f["sha256"],"artifactRef":f"estate.json#/nodes/{role}/rounds/{stage-1}/files/{i}"} for i,f in enumerate(phase["files"])]
            repos=[f"{root}/apps/{n}" for n in phase.get("repositories",[])]
            item["nodes"].append({"role":role,"sourceNode":desc["sourceNode"],"files":files,
                                  "fileRoot":root if files else None,"repositories":repos})
            for endpoint in phase["endpoints"]:
                item["network"].append({"kind":"estate-tls","role":role,"sourceNode":desc["sourceNode"],
                    "sni":endpoint["dns"],"port":endpoint["port"],"sourceLeafSHA256":endpoint["sourceLeaf"]})
        for profile in plan["rounds"][stage-1]["profiles"]:
            role=profile["role"]
            item["network"].append({"kind":"signed-handoff-tls","role":role,"port":8440+stage,
                "sni":role,"sourceLeafSHA256":profile.get("sourceLeaf")})
        if sites:
            for route in sites["rounds"][stage-1]["routes"]:
                item["network"].append({"kind":"archive-front-tls","role":"edge","sourceNode":route["sourceNode"],
                    "port":8601,"sni":route["dns"],"sourceLeafSHA256":route["sourceFrontLeaf"]})
                item["network"].append({"kind":"archive-origin-tls","role":route["originRole"],"sourceNode":route["originNode"],
                    "port":8601,"sni":route["originDNS"],"sourceLeafSHA256":route["sourceOriginLeaf"]})
        if graph:
            for node in graph["nodes"]:
                if node["mode"]=="tls":
                    item["network"].append({"kind":"service-graph-tls","role":node["role"],"sourceNode":node["host"],
                        "port":8700+stage,"sni":node["dns"],"sourceLeafSHA256":graph["rounds"][stage-1]["records"][node["id"]]["observedLeafSHA256"]})
        lab.require(all(x["port"]!=ACCESS_PORT and ROLE.fullmatch(x["role"]) for x in item["network"]),"harness leaked into network scope")
        lab.require(len({(x["role"],x["port"],x["sni"]) for x in item["network"]})==len(item["network"]),"ambiguous scoped endpoint")
        result["rounds"].append(item)
    return result

def observed(plan, nodes, sites, graph, evidence, engine, state, stage, access=None):
    """Use current receipt and inspect only exact owned containers, not IP ranges."""
    item=expected(plan,nodes,sites,graph)["rounds"][stage-1]
    cycle=evidence["estate"]["rounds"][stage-1]
    confirmed={n["role"]:n for n in cycle["nodes"] if n["sourceNodeObserved"]}
    live=[]
    for n in item["nodes"]:
        r=confirmed[n["role"]]
        lab.require({(x["path"],x["sha256"]) for x in r.get("files",[])}==
                    {(x["path"].split(f'/work/estate/{stage}/files/',1)[1],x["sha256"]) for x in n["files"]},
                    "scope file readback mismatch")
        live.append({**n,"artifactManifestSHA256":r["manifestSHA256"],"ssh":(access or {}).get(n["role"])})
    # Endpoint identities are derived from actual observed receipt, not source certificate fingerprints.
    actual=[]
    for n in cycle["nodes"]:
        for v in n["verifiedServices"]:
            actual.append({"kind":"estate-tls","role":n["role"],"port":int(v["port"]),
                           "leafSHA256":v["leafSHA256"],"receipt":v})
    hand=evidence["handoff"]["rounds"][stage-1]
    for role,cert in hand.get("certificates",{}).items():
        actual.append({"kind":"signed-handoff-tls","role":role,"port":8440+stage,
                       "leafSHA256":cert["leafSHA256"],"receipt":cert})
    if sites:
        ch=evidence["channels"]["rounds"][stage-1]
        # Front endpoints are independently probed. Origin listener is live but individual
        # direct observation may be absent; publish config scope separately, not as observed.
        for row in ch["channels"]:
            a=row["actual"]
            actual.append({"kind":"archive-front-tls","role":"edge","port":8601,"sni":row["dns"],
                           "leafSHA256":a["leafSHA256"],"receipt":a})
    if graph:
        for n in evidence["serviceGraph"]["rounds"][stage-1]["nodes"]:
            if "listener" in n:
                l=n["listener"]
                actual.append({"kind":"service-graph-tls","role":n["runtimeRole"],"port":int(l["port"]),
                               "leafSHA256":l.get("leafSHA256"),"receipt":l})
    def address(role):
        info=engine.info("container",lab.resource(state,role))
        lab.require(info["Config"]["Labels"].get(lab.LABEL)==state["prefix"],"scope includes unrelated container")
        network=info["NetworkSettings"]["Networks"]
        lab.require(set(network)=={state["prefix"]},"wrong live scope network")
        return str(ipaddress.ip_address(network[state["prefix"]]["IPAddress"]))
    for n in live:n["address"]=address(n["role"])
    network=[]
    for ep in item["network"]:
        hits=[a for a in actual if (a["kind"],a["role"],a["port"])==(ep["kind"],ep["role"],ep["port"]) and
              (not a.get("sni") or a["sni"]==ep["sni"])]
        lab.require(len(hits)<=1,"ambiguous actual endpoint")
        network.append({**ep,"address":address(ep["role"]),"observation":("verified-runtime" if hits and hits[0]["leafSHA256"] else "listener-confirmed-leaf-unmeasured" if hits else "planned-live-not-independently-probed"),
                        "runtimeLeafSHA256":hits[0]["leafSHA256"] if hits else None})
    return {"schema":1,"case":plan["case"],"stage":stage,"status":"ready-local-checkpoint",
            "networkName":state["prefix"],"nodes":live,"network":network,
            "preparedBindingsSHA256":evidence["preparedBindingsSHA256"],"harnessExclusions":EXCLUDED,
            "authorization":{"policy":"default-deny-outside-listed-paths-and-endpoints","excludedRoundRoot":f"/work/estate/{3-stage}","authorizedHostRoles":sorted((access or {}).keys()),"note":"Only current listed artifact roots/repositories and explicit business endpoints; no network sweep or harness paths."},
            "limitations":["Source pins and runtime certificate fingerprints are different dimensions.",
                "SSH is an optional access mechanism, not a business crypto asset.",
                "This runner readback is not an external scanner result."]}

def target_manifest(scope, reference_sha):
    """Connection/scope contract for external collectors, without expected findings.

    The detailed reference scope remains available separately for benchmark operators.
    Do not feed it to a product when evaluating independent discovery.
    """
    lab.require(scope["schema"]==1 and scope["stage"] in (1,2) and lab.DIGEST.fullmatch(reference_sha),
                "invalid runtime scope commitment")
    stage=scope["stage"];root=f"/work/estate/{stage}/files"
    active=scope["status"]=="ready-local-checkpoint"
    lab.require(re.fullmatch(r"fixture-[0-9a-f]{16}",scope["networkName"]),"wrong dedicated target network")
    def address(value):
        ip=ipaddress.ip_address(value)
        lab.require(ip.version==4 and ip.is_private and not ip.is_loopback,"non-private target address")
    hosts=[]
    authorized=set(scope["authorization"]["authorizedHostRoles"]) if active else set()
    for n in scope["nodes"]:
        host={k:n[k] for k in ("role","sourceNode","address")}
        lab.require(ROLE.fullmatch(host["role"]), "invalid target role");address(host["address"])
        s=n.get("ssh")
        if s and n["role"] in authorized:
            lab.require(n.get("fileRoot")==root, "authorized file root differs")
            host["ssh"]={k:s[k] for k in ("account","port","hostKeyPublic","hostKeyFingerprint","status")}
            host["readRoots"]=[root]
            host["repositories"]=n.get("repositories",[])
            lab.require(all(x.startswith(root+"/") and all(re.fullmatch(r"[A-Za-z0-9_.-]+",v) and v not in (".","..") for v in x[len(root)+1:].split("/")) for x in host["repositories"]), "repository outside current scope")
        else:
            host["ssh"]=None
            host["readRoots"]=[]
            host["repositories"]=[]
        hosts.append(host)
    endpoints=[]
    for e in scope["network"]:
        lab.require(ROLE.fullmatch(e["role"]) and type(e["port"]) is int and 1<=e["port"]<=65535 and e["port"]!=ACCESS_PORT and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",e["sni"]), "invalid target endpoint");address(e["address"])
        target={k:e[k] for k in ("role","address","port","sni")}
        if e.get("sourceNode") is not None:target["sourceNode"]=e["sourceNode"]
        endpoints.append(target)
    return dict(schema=1,profile="collector-connection-targets",case=scope["case"],stage=stage,
                status=scope["status"],networkName=scope["networkName"],nodes=hosts,network=endpoints,
                authorization=dict(active=active,authorizedHostRoles=sorted(authorized),policy="current declared read roots and named endpoints only"),
                harnessExclusions=scope["harnessExclusions"],referenceScopeSHA256=reference_sha,
                limitation="Connection and authorized scope only; no expected file inventory, material digests or certificate identities. The separate reference scope is for independent comparison, not collector input.")

def publish_target(path, stage, evidence):
    scope=lab.read_json(path);target=path.with_name(f"target-round-{stage}.json")
    value=target_manifest(scope,lab.sha(path.read_bytes()))
    lab.record(target,value)
    if scope["status"]=="ready-local-checkpoint":
        ready=path.with_name(f"target-round-{stage}.ready.json")
        lab.record(ready,value)
        for row in evidence["scopeManifests"]:
            if row["stage"]==stage:
                row.update(targetReadySnapshot=ready.name,targetReadySHA256=lab.sha(ready.read_bytes()),
                           targetManifest=target.name,targetManifestSHA256=lab.sha(target.read_bytes()))
    else:
        for row in evidence.get("scopeManifests",[]):
            if row["stage"]==stage:
                row.update(targetManifest=target.name,targetFinalSHA256=lab.sha(target.read_bytes()))

def close_checkpoint(path, evidence, stage, errors=None):
    """Never leave a current manifest advertised READY after closure failure."""
    if not path.is_file(): return
    errors=errors or {}
    scope=lab.read_json(path)
    scope["status"]="interrupted-checkpoint" if errors else "closed-checkpoint"
    if errors: scope["closureErrors"]=[{"role":r,"error":str(v)[:180]} for r,v in sorted(errors.items())]
    for node in scope["nodes"]:
        if node.get("ssh"):
            node["ssh"]["status"]="closure-unverified" if ("checkpoint" in errors or node["role"] in errors) else "closed"
    lab.record(path,scope)
    for record in evidence.get("scopeManifests",[]):
        if record["stage"]==stage:
            record.update({"finalManifest":path.name,"finalSHA256":lab.sha(path.read_bytes()),
                           "status":"interrupted" if errors else "closed"})
    if path.with_name(f"target-round-{stage}.json").is_file():
        publish_target(path,stage,evidence)

def main():
    import argparse, containers
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--prepared",required=True,type=Path);cli.add_argument("--out",required=True,type=Path)
    args=cli.parse_args();src=args.prepared.resolve(strict=True)
    dst=lab.distinct_destination(args.out,(src,lab.KIT));dst.mkdir(parents=True)
    for case in containers.select(src,"all"):
        plan,_,nodes,sites,graph=containers.check_here(case)
        value=expected(plan,nodes,sites,graph)
        value["preparedBindingsSHA256"]=lab.sha((case/"bindings.json").read_bytes())
        lab.record(dst/(plan["case"]+".json"),value)
    print("Bound scope manifests generated; no Docker or observation claim")
if __name__=="__main__":main()
