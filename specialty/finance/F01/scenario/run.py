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


def exercise(out, loan, wd, settings, args):
    from deployment import local_env
    from checks import record, no_future, triplet, ACTIVE, digest, need
    import dayend, employee, publication, deposits
    estate = out/"estate"
    root = estate/"F01"
    cmd = [sys.executable,"-I","-B","-X","utf8",settings.KIT/"launch.py","start","F01",
           "--out",estate,"--node",settings.NODE,"--go",settings.GO,"--cc",settings.ZIG,
           "--openssl",settings.SSL,"--jobs","1"]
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
            if getattr(args,"index_window",None):args.index_window(n)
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
        native_line=inbox.get(timeout=300)
        need(native_line=="VERIFIED F01" and proc.wait(timeout=90)==0,"Native session did not finish")
        print(native_line,flush=True)
        return dict(case="F01",receipt=seal,files=digest(root/"files.json"),shutdown=digest(root/"shutdown.json"))
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        proc.wait(timeout=240)
        reader.join(5)
        proc.stdout.close()

