"""Run a synthetic bank on a Windows x64 host with a local Linux container engine."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import queue
import re
import subprocess
import time
import sys
import tempfile
import threading
import types

HERE = Path(__file__).resolve().parent
if not (sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        and sys.version_info >= (3, 12)):
    raise SystemExit("Run with Python 3.12+ and -I -B -X utf8.")
sys.path.insert(0, str(HERE))
import assemble

def image_id(text):
    if not re.fullmatch("sha256:[0-9a-f]{64}", text):
        raise argparse.ArgumentTypeError("Use an exact local Linux image ID.")
    return text

def options():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base", type=Path, default=HERE.parents[1]/"environments")
    cli.add_argument("--suppliers", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--assemble-only", action="store_true")
    cli.add_argument("--pause", action="store_true")
    for name in ("node", "go", "zig", "openssl", "docker"):
        cli.add_argument("--"+name, type=Path)
    cli.add_argument("--docker-sha256")
    cli.add_argument("--node-image", type=image_id)
    cli.add_argument("--python-image", type=image_id)
    return cli.parse_args()

def setup(args, out, wd):
    need = assemble.need
    settings = types.ModuleType("settings")
    settings.KIT = out/"kit"
    settings.SCRATCH = wd
    settings.PIPE = "npipe:////./pipe/dockerDesktopLinuxEngine"
    settings.IMAGE = args.node_image
    need(os.name == "nt" and args.node_image and args.python_image, "Use Windows and two local Linux images.")
    for name in ("node","openssl","go","zig","docker"):
        given = getattr(args, name)
        need(given and given.is_absolute(), "Pass a trusted absolute executable path for --"+name)
        tool = assemble.local(given)
        need(tool.is_file() and tool.name.lower()==name+".exe", "Wrong tool name for "+name)
        setattr(settings, "SSL" if name=="openssl" else name.upper(), tool)
    for tool, digest in (
        (settings.DOCKER, args.docker_sha256),
        (settings.GO, "21761eceb9302062c9623fb699f332c8c7fe000f15f70efe8da01a2cfbbc16b9"),
        (settings.ZIG, "1ddf230367e07738c4a769eae66c1db7469e37bd520e81c86356453d0db2b9fd")):
        need(digest and hashlib.sha256(tool.read_bytes()).hexdigest()==digest.lower(), "Unexpected "+tool.name+" checksum")
    sys.modules["settings"] = settings
    from deployment import docker
    for ident in (args.node_image, args.python_image):
        item = json.loads(docker("image","inspect",ident))[0]
        conf = item["Config"]
        need(item["Id"]==ident and item["Os"]=="linux" and item["Architecture"]=="amd64"
             and not conf.get("Volumes") and not conf.get("Healthcheck")
             and (ident != args.python_image or not conf.get("Entrypoint")), "Incompatible local image")
    return settings

def exercise(out, loan, wd, settings, args):
    from deployment import local_env
    from checks import record, no_future, triplet, ACTIVE, digest, need
    import dayend, employee, publication, deposits
    estate = out/"estate"
    root = estate/"F01"
    cmd = [sys.executable,"-I","-B","-X","utf8",settings.KIT/"launch.py","start","F01",
           "--out",estate,"--node",settings.NODE,"--go",settings.GO,"--zig",settings.ZIG,
           "--openssl",settings.SSL]
    inbox = queue.Queue()
    proc = subprocess.Popen(cmd,cwd=wd,env=local_env(wd),stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    def pump():
        try:
            for line in proc.stdout:
                inbox.put(line.decode("utf8").strip())
        finally:
            inbox.put(None)
    reader = threading.Thread(target=pump,daemon=True)
    reader.start()
    started = time.monotonic()
    def live_inputs(n):
        from checks import directory
        return {p.relative_to(out).as_posix():directory(p) for p in (
            root / f"round-{n}", root / "repos", root / "inventory", loan.dest, settings.KIT,
            out / "dayend", out / "employee", out / "deposits-isolation", out / "publication")}
    prior = {}
    seal = None
    try:
        for n, instruction in enumerate(("next","reset"),1):
            # Each request is answered only after the native role has submitted its input.
            staff = employee.deliver(root,n,inbox.get(timeout=1200),proc.stdin,inbox)
            rate = publication.deliver(root,n,inbox.get(timeout=300),proc.stdin)
            close = dayend.exchange(root,n,inbox.get(timeout=300),proc.stdin)
            need(inbox.get(timeout=300)==f"READY F01 {n}","Missing collection window")
            no_future(root,n)
            ledger = deposits.witness(root,n,args.python_image)
            current = root/f"round-{n}"
            wire = triplet(current/ACTIVE,n)
            result = loan.exchange(n,wire,prior)
            prior = result["archive"]
            if n==2:
                need(digest(loan.dest/"window-1.json")==seal,"First handoff changed")
            seal = record(loan.dest/f"window-{n}.json",dict(stage=n,ledger=ledger,staff=staff,
                rate=rate,close=close,scope=digest(current/"scope.json"),prior=seal,**result))
            baseline = live_inputs(n)
            print("READY F01",n,flush=True)
            if args.pause:
                print("Enter "+instruction+" to continue.",flush=True)
                if sys.stdin.readline().strip()!=instruction:
                    raise SystemExit("Stopped at the collection window.")
            no_future(root,n)
            need(time.monotonic()-started < 1500, "Session too long for short-lived identities. Start a new run.")
            need(digest(loan.dest/f"window-{n}.json")==seal and live_inputs(n)==baseline,
                 "Collection inputs changed while paused")
            need(loan.state("archive")==prior and loan.state("intake")==result["intake"], "Delivery changed")
            proc.stdin.write((instruction+"\n").encode("ascii"))
            proc.stdin.flush()
        need(inbox.get(timeout=300)=="VERIFIED F01" and proc.wait(timeout=90)==0,"Native session did not finish")
        return dict(case="F01",receipt=seal,files=digest(root/"files.json"),shutdown=digest(root/"shutdown.json"))
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        proc.wait(timeout=240)
        reader.join(5)
        proc.stdout.close()

def main():
    args = options()
    out = assemble.local(args.out)
    assemble.need(not out.exists() and out.parent.is_dir() and "," not in str(out)
                  and not any(out.is_relative_to(p) for p in (HERE.parents[1], assemble.local(args.base), assemble.local(args.suppliers))),
                  "Choose a new output path outside the checkout and build folders.")
    out.mkdir()
    assemble.assemble(argparse.Namespace(base=args.base, suppliers=args.suppliers, out=out/"kit"),
                      *assemble.inputs(assemble.local(args.base)))
    if args.assemble_only:
        return
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        wd = Path(scratch)
        settings = setup(args,out,wd)
        from deployment import Loan, prepare
        from checks import record
        loan = Loan(prepare(out))
        try:
            loan.deploy()
            result = exercise(out,loan,wd,settings,args)
        finally:
            loan.cleanup()
    record(out/"completed.json",result)
    print("Closed both windows. Results remain in your output folder.")

if __name__=="__main__":
    main()
