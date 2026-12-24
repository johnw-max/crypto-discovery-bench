"""Run two fresh service windows with their application workflows on Windows."""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ENV = HERE.parent / "environments"
CASES = ("C02", "C03", "C04", "P01", "R04", "T04")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(p):
    return json.loads(p.read_bytes())


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def safe(base, name):
    p = base / name
    require(name and not Path(name).drive and ":" not in name and "\\" not in name
            and not Path(name).is_absolute() and ".." not in Path(name).parts
            and p.resolve().is_relative_to(base.resolve()), "invalid path")
    for item in (p, *p.parents):
        require(not item.is_symlink() and not item.is_junction(), "linked files not accepted")
        if item == base:
            break
    return p


def write(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("xb") as f:
        f.write(data)


def store(p, obj):
    write(p, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf8"))


def transfer(src, dest, pin=None):
    data = src.read_bytes()
    require(b"PRIVATE KEY-----" not in data, "key material outside scope")
    if pin:
        require(hashlib.sha256(data).hexdigest() == pin, "file changed")
    write(dest, data)


def exchange(child, word=None, expected=None):
    if word is not None:
        child.stdin.write(word + "\n")
        child.stdin.flush()
    text = child.stdout.readline().strip()
    require(text and (expected is None or text == expected), "unexpected service response: " + text[:90])
    return json.loads(text) if expected is None else text


@contextlib.contextmanager
def job(argv, out, env, log):
    with (out / log).open("xb") as stderr:
        proc = subprocess.Popen(argv, cwd=out, env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=stderr, text=True, encoding="utf8")
        try:
            yield proc
        finally:
            if log == "runtime.stderr" and proc.poll() is None and sys.exc_info()[0] is not None:
                with contextlib.suppress(BrokenPipeError):
                    proc.stdin.write("reset\n")
                    proc.stdin.flush()
            with contextlib.suppress(BrokenPipeError):
                proc.stdin.close()
            proc.stdout.read()
            proc.stdout.close()
            status = proc.wait()
        require(status == 0, f"child exited {status}; see {log}")


def current_window(node, src, native, out, env, n):
    command = [node, src / "integration/ready.mjs", str(n), native]
    if n == 2:
        prior = out / "window-1.json"
        command += [prior, digest(prior)]
    return subprocess.check_output(command, cwd=out, env=env, timeout=60)


def apply_workflow(worker, n, out, session):
    folder = out / "procedure"
    if n == 1:
        msg = exchange(worker, "first")
        require(msg["phase"] == 1 and msg["first"] == digest(folder / "at-1.json"), "wrong initial receipt")
        return msg["session"]
    receipt = exchange(worker, "second")
    require(receipt["phase"] == "received" and receipt["session"] == session
            and receipt["arrival"] == digest(folder / "at-acceptance.json"), "receipt mismatch")
    msg = exchange(worker, "examine")
    require(msg["phase"] == 2 and msg["session"] == session
            and msg.get("report", msg.get("docket")) == digest(folder / "at-2.json"), "second-window mismatch")
    return session


def collectable(case, src, native, out, n):
    stage = native / f"round-{n}"
    front = out / f"front-{n}"
    if case == "T04":
        for k, target in read(src / "collection.json")[str(n)].items():
            require(target.startswith(("forms/", "collection/")), "bad collection group")
            transfer(safe(native, k), safe(front, target))
    else:
        data = read(stage / "technical/readback.json")
        require(data["stage"] == n, "wrong stage")
        for kind, attr in (("nodes", "selected"), ("software", "samples")):
            for name, pin in data[attr].items():
                key = kind + "/" + name
                transfer(safe(stage, key), safe(front / "collection", key), pin)
        for item in (native / "repos").rglob("*"):
            if item.is_file():
                key = item.relative_to(native).as_posix()
                transfer(safe(native, key), safe(front / "collection", key))
        for item in (out / "procedure/actors").glob("*/app/**/*.mjs"):
            key = item.relative_to(out).as_posix()
            transfer(safe(out, key), safe(front / "collection/deployed", key))
        for name in ("interviews.json", "hsm-keys.csv"):
            if (stage / name).is_file():
                transfer(stage / name, front / "forms" / name)
        forms = ("cmdb-export.csv", "names.csv") if n == 1 else ("amendment.csv",)
        for name in forms:
            transfer(native / "inventory" / name, front / "forms/inventory" / name)
    scope = read(stage / "scope.json")
    require(scope["phase"] == n, "wrong window")
    targets = []
    for t in scope["targets"]:
        require(ipaddress.ip_address(t["ip"]).is_loopback and t["dns"].endswith(".test")
                and 1024 <= t["port"] <= 65535, "invalid service boundary")
        targets.append({k: t[k] for k in ("node", "ip", "port", "dns")})
    store(front / "targets.json", targets)
    return front


def snapshot(folder):
    return {p.relative_to(folder).as_posix(): digest(p) for p in sorted(folder.rglob("*")) if p.is_file()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--out", type=Path, required=True, help="new directory outside this checkout")
    parser.add_argument("--pause", action="store_true", help="keep each window open for local observation")
    for key in ("node", "openssl", "go", "zig"):
        parser.add_argument("--" + key, default=key)
    args = parser.parse_args()
    require(os.name == "nt" and sys.flags.isolated and sys.dont_write_bytecode and __debug__, "use Windows with python -I -B")
    tools = {k: Path(shutil.which(v) or v).resolve(strict=True)
             for k, v in vars(args).items() if k in ("node", "openssl", "go", "zig")}
    require(all(v.is_file() for v in tools.values()), "missing compiler or interpreter")
    case, out = args.case, args.out.resolve()
    require(not out.is_relative_to(HERE.parent) and not out.exists(), "use a new external output directory")
    src = HERE / case
    native = out / "native" / case
    pins = read(src / "files.json")
    require(snapshot(src) == {**pins, "files.json": digest(src / "files.json")}, "scenario changed")
    require(digest(ENV / "manifest.json") == "47dab681b8fde54bad37e77cd48ecfc99db7a2869befb8625947f256f530e1bd",
            "environment version mismatch")
    out.mkdir(parents=True)
    tmp = out / "tmp"
    tmp.mkdir()
    env = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATHEXT")}
    env.update({k: str(tmp) for k in ("HOME", "TEMP", "TMP", "USERPROFILE")})
    command = [sys.executable, "-I", "-B", "-X", "utf8", ENV / "launch.py", "start", case, "--out", native.parent, "--jobs", "1"]
    for key, path in tools.items():
        command.extend(["--" + key, path])
    node = tools["node"]
    role = [node, "--disable-warning=ExperimentalWarning", src / "session.mjs"]
    role += [native, out, "field"] if case == "T04" else [out]
    session = None
    receipts = []
    with job(command, out, env, "runtime.stderr") as runtime, job(role, out, env, "application.stderr") as worker:
        for n, action in ((1, "next"), (2, "reset")):
            exchange(runtime, expected=f"READY {case} {n}")
            require(n != 1 or not (native / "round-2").exists(), "early second window")
            if case == "T04":
                front = collectable(case, src, native, out, n)
                exchange(worker, f"frame-{n}", f"STAGED {n}")
            else:
                window = current_window(node, src, native, out, env, n)
                write(out / f"window-{n}.json", window)
                frame = json.loads(window)["window"]
                require(n == frame["round"] and frame["inputs"], "empty or misplaced frame")
                for key, pin in frame["inputs"].items():
                    transfer(safe(native, key), safe(out / "inputs" / f"w{n}", key), pin)
                calendar = "integration/window-" + str(n) + ".json"
                if calendar in pins:
                    transfer(src / calendar, out / "inputs" / f"w{n}" / "business.json", pins[calendar])
                if n == 1 and "integration/target.csv" in pins:
                    transfer(src / "integration/target.csv", out / "inputs/w1/target.dat", pins["integration/target.csv"])
                session = apply_workflow(worker, n, out, session)
                front = collectable(case, src, native, out, n)
            files = snapshot(front)
            require(files and runtime.poll() is None, "window closed")
            store(out / f"available-{n}.json", files)
            print(f"READY {case} {n}   {front}", flush=True)
            if args.pause:
                print("Enter " + action + " to continue.", flush=True)
                require(input().strip() == action, "cancelled")
            require(files == snapshot(front), "collection view changed")
            if case == "T04":
                exchange(worker, f"finish-{n}", f"CHECKED {n}")
            else:
                require(window == current_window(node, src, native, out, env, n), "inputs changed")
            receipts.append(files)
            runtime.stdin.write(action + "\n")
            runtime.stdin.flush()
        exchange(runtime, expected="VERIFIED " + case)
        if case == "T04":
            exchange(worker, expected="CLOSED")
        if case == "R04":
            after = out / "inputs/after"
            for file in (src / "integration/appeal.json", native / "inventory/amendment.csv"):
                transfer(file, after / file.name)
            msg = exchange(worker, "copy")
            require(msg["session"] == session and msg["copied"] == digest(out / "procedure/at-copy.json"), "copy receipt")
    shutdown = read(native / "shutdown.json")
    require(shutdown["temporary_removed"] and not any(shutdown["exit"].values()), "incomplete shutdown")
    store(out / "completed.json", dict(case=case, windows=receipts, environment=digest(native / "files.json"),
                                      scenario=digest(src / "files.json")))
    print("VERIFIED", case)


if __name__ == "__main__":
    main()
