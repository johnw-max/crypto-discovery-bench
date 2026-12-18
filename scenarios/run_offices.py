"""Run two local inventory windows and the three signed office jobs in each."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "environments"
CASES = "R02 L02 T01 T03 H01 H02 H03 H04 P02 P03 P04 L03 L04".split()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(directory):
    return {p.relative_to(directory).as_posix(): digest(p)
            for p in sorted(directory.rglob("*")) if p.is_file()}


def project(native, front, n, pin):
    """Admit only the paths promised for this round. Keep custody records separate."""
    current = native / f"round-{n}"
    mapping = {}
    for directory in (native / "repos", current / "nodes",
                      current / "software", current / "references"):
        for src in directory.rglob("*"):
            if not src.is_file() or src.suffix in {".p12", ".available"}:
                continue
            rel = src.relative_to(native)
            sub = rel if rel.parts[0] == "repos" else src.relative_to(current)
            mapping[rel.as_posix()] = front / "collection" / sub
    forms = ["cmdb-export.csv", "names.csv"] if n == 1 else ["amendment.csv"]
    for name in forms:
        mapping["inventory/" + name] = front / "forms" / name
    for name in ("hsm-keys.csv", "interviews.json"):
        mapping[f"round-{n}/" + name] = front / "forms" / name
    paths = ("\n".join(sorted(mapping)) + "\n").encode()
    require(hashlib.sha256(paths).hexdigest() == pin, "Unexpected collection scope")
    for rel, dst in mapping.items():
        src = native / rel
        require(src.resolve() == src and not src.is_symlink(), "Linked source")
        content = src.read_bytes()
        require(b"PRIVATE KEY-----" not in content, "Unexpected signing material")
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as stream:
            stream.write(content)
    scope = read(current / "scope.json")
    require(scope["phase"] == n, "Window mismatch")
    peers = []
    for target in scope["targets"]:
        require(ipaddress.ip_address(target["ip"]).is_loopback
                and target["dns"].endswith(".test")
                and 0 < target["port"] < 65536, "Invalid local target")
        peers.append({k: target[k] for k in ("node", "dns", "ip", "port")})
    save(front / "targets.json", peers)
    return mapping


def inspect(native, out, n, mapping):
    front = out / f"front-{n}"
    result = read(out / f"work-{n}.json")
    source = result["source"]
    require(source["n"] == n and all(x["rec"]["mail"] == source["mail"]
            for x in result["actual"].values()), "Receipt mismatch")
    for rel, expected in source["inputs"].items():
        require(digest(native / rel) == expected, "Native input changed")
    for rel, expected in result["paths"].items():
        require(digest(front / "collection" / rel) == expected, "Desk input changed")
    for rel, dst in mapping.items():
        require(digest(native / rel) == digest(dst), "Projection changed")
    return {"round": n, "receipt": digest(out / f"work-{n}.json"),
            "window": inventory(front)}


def tool(name):
    path = Path(shutil.which(name) or name).resolve()
    require(path.is_file(), f"Provide a trusted executable for {name}")
    return str(path)


def run(args, tools):
    out, case = args.out, args.case
    native = out / "native" / case
    plan = read(HERE / case / "offices.json")
    scratch = out / "scratch"
    scratch.mkdir()
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATHEXT"}}
    env.update({k: str(scratch) for k in ("HOME", "USERPROFILE", "TMP", "TEMP")})
    command = [sys.executable, "-I", "-B", "-X", "utf8", BASE / "launch.py",
               "start", case, "--out", native.parent, "--jobs", "1"]
    for key, path in tools.items():
        command.extend(["--" + key, path])
    steps = []
    with (out / "runtime.log").open("xb") as log, subprocess.Popen(
            command, cwd=out, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=log, encoding="utf-8", creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
    ) as child:
        waiting = False
        try:
            for n, advance in ((1, "next"), (2, "reset")):
                status = child.stdout.readline().strip()
                require(status == f"READY {case} {n}", "Runtime did not open. See runtime.log")
                waiting = True
                require(n == 2 or not (native / "round-2").exists(), "Premature second round")
                front = out / f"front-{n}"
                files = project(native, front, n, plan["scopeDigests"][str(n)])
                subprocess.run([tools["node"], "--disable-warning=ExperimentalWarning",
                                HERE / "offices" / "dispatch.mjs", case, out, str(n)],
                               cwd=out, env=env, stdout=log, stderr=log, timeout=80, check=True)
                receipt = inspect(native, out, n, files)
                save(out / f"index-{n}.json", receipt)
                steps.append(digest(out / f"index-{n}.json"))
                print("OPEN", case, n, front, flush=True)
                if args.pause:
                    reply = input(f"Type {advance} to continue, or stop to end early: ")
                    require(reply.strip() == advance, "Operator stopped the session")
                require(receipt == inspect(native, out, n, files), "Window changed")
                child.stdin.write(advance + "\n")
                child.stdin.flush()
                waiting = False
            require(child.stdout.readline().strip() == "VERIFIED " + case,
                    "Native verification failed. See runtime.log")
        finally:
            # Only this child owns the session. Its normal reset closes both windows.
            if waiting and child.poll() is None:
                try:
                    child.stdin.write("reset\n")
                    child.stdin.flush()
                except BrokenPipeError:
                    pass
            child.stdin.close()
            child.stdout.read()
            child.wait()
    require(child.returncode == 0, "Local runtime failed")
    shutdown = read(native / "shutdown.json")
    require(shutdown["temporary_removed"] and not any(shutdown["exit"].values()),
            "Incomplete shutdown")
    native_index = inventory(native)
    root_hash = native_index.pop("files.json")
    require(native_index == read(native / "files.json"), "Native manifest mismatch")
    save(out / "complete.json", {"case": case, "windows": steps, "native": root_hash,
                                "roleReceipts": [digest(out / f"work-{i}.json") for i in (1, 2)]})
    print("COMPLETE", case, out, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=str.upper, choices=CASES)
    parser.add_argument("--out", type=Path, required=True, help="New directory for this run")
    parser.add_argument("--pause", action="store_true", help="Keep each observation window open")
    names = ("node", "go", "zig", "openssl")
    for name in names:
        parser.add_argument("--" + name, default=name)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "Use python -I -B")
    require(sys.platform == "win32", "The native environment requires Windows x64")
    require((BASE / "launch.py").is_file(), "Install scenarios beside environments")
    args.out = args.out.resolve()
    require(not args.out.is_relative_to(BASE) and not args.out.is_relative_to(HERE),
            "Choose output outside environments and scenarios")
    require(not args.out.exists(), "Choose a new output directory")
    require(not set("*?[]").intersection(str(args.out)), "Choose a plain local path")
    require(not str(args.out).startswith("\\\\"), "Use local storage")
    tools = {name: tool(getattr(args, name)) for name in names}
    args.out.mkdir(parents=True, exist_ok=False)
    try:
        run(args, tools)
    except BaseException as exc:
        save(args.out / "incomplete.json", {"case": args.case, "error": type(exc).__name__})
        raise


if __name__ == "__main__":
    main()
