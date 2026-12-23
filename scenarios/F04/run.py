"""Prepare or run the F04 insurance simulation using a local, trusted Node image."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / "environments"
BASE_HASH = "d70df744cf6d0de962b42071d72faec520d578bc81ca029fadd3274f7dd5e50b"
OVERLAY_HASH = "144b080c37eff6f3994a6aae1065d06c51bb73a9902f94fe805f40f8510883cb"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def save(file, value):
    with file.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write("\n")


def read(file):
    return json.loads(file.read_bytes())


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(directory):
    return {p.relative_to(directory).as_posix(): digest(p)
            for p in sorted(directory.rglob("*")) if p.is_file()}


def sources():
    """Validate pinned inputs. Ignore unlisted local files and keep base files untouched."""
    selected = {}
    for tree, name, sha in ((BASE, BASE / "manifest.json", BASE_HASH),
                            (HERE / "overlay", HERE / "files.json", OVERLAY_HASH)):
        require(name.is_file() and not name.is_symlink() and digest(name) == sha,
                f"Unexpected {name.name}. Use an unmodified checkout with LF line endings.")
        for item, fingerprint in read(name).items():
            src = tree / item
            require(src.is_file() and src.resolve() == src and src.is_relative_to(tree)
                    and not src.is_symlink() and digest(src) == fingerprint, f"Source mismatch: {item}")
            selected[item] = (src, fingerprint)
    return selected


def stage(selected, target):
    for item, (src, fingerprint) in selected.items():
        dest = target / item
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(src.read_bytes())
        require(digest(dest) == fingerprint, f"Source changed: {item}")
    save(target / "manifest.json", {k: v[1] for k, v in selected.items()})


def tool(name):
    require(not name.startswith(("\\\\", "//")), "Use a local tool")
    binary = Path(shutil.which(name) or name).resolve()
    require(binary.is_file() and binary.suffix.lower() == ".exe"
            and not str(binary).startswith("\\\\"), f"Local executable required: {name}")
    return binary


def copy_material(source, dest):
    require(source.resolve() == source and not source.is_symlink(), "Linked material")
    raw = source.read_bytes()
    require(b"PRIVATE KEY-----" not in raw, "Unexpected private material")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("xb") as output:
        output.write(raw)


def project(native, front, n):
    """Expose selected material from one window. Internal execution logs stay separate."""
    phase = native / f"round-{n}"
    extensions = {".crt", ".pem", ".der", ".cer", ".pub", ".js", ".mjs", ".mts", ".ts", ".py",
                  ".c", ".h", ".go", ".mod", ".java", ".rs", ".cs", ".rb", ".php", ".yaml",
                  ".toml", ".ini", ".conf", ".cfg", ".properties", ".xml", ".yml",
                  ".dll", ".exe", ".so", ".elf", ".zig"}
    configs = {"authority-policy.json", "client.json", "hsm-inventory.csv", "hsm-observations.csv"}
    for directory in (native / "repos", phase / "nodes", phase / "software", phase / "references"):
        for src in directory.rglob("*"):
            if not src.is_file() or (src.suffix.lower() not in extensions and src.name not in configs):
                continue
            path = src.relative_to(native if directory.name == "repos" else phase)
            copy_material(src, front / "collection" / path)
    forms = ["cmdb-export.csv", "names.csv"] if n == 1 else ["amendment.csv"]
    for name in forms:
        copy_material(native / "inventory" / name, front / "forms" / name)
    for name in ("hsm-keys.csv", "interviews.json"):
        copy_material(phase / name, front / "forms" / name)
    scope = read(phase / "scope.json")
    require(scope["phase"] == n, "Window mismatch")
    peers = []
    for entry in scope["targets"]:
        require(ipaddress.ip_address(entry["ip"]).is_loopback and entry["dns"].endswith(".test")
                and 0 < entry["port"] < 65536, "Unexpected target")
        peers.append({key: entry[key] for key in ("node", "dns", "ip", "port")})
    save(front / "targets.json", peers)
    return {"files": inventory(front), "scope": digest(phase / "scope.json")}


def session(out, tree, args, tools):
    native = out / "native" / "F04"
    env = {name: os.environ[name] for name in ("SystemRoot", "SystemDrive", "WINDIR", "PATHEXT")
           if name in os.environ}
    env.update({k: str(out) for k in ("HOME", "USERPROFILE", "TMP", "TEMP")})
    env.update(BENCH_DOCKER=str(tools["docker"]), BENCH_PIPE="npipe:////./pipe/" + args.engine,
               BENCH_IMAGE=args.image)
    command = [sys.executable, "-I", "-B", "-X", "utf8", tree / "launch.py",
               "start", "F04", "--out", native.parent, "--jobs", "1"]
    for key in ("node", "go", "zig", "openssl"):
        command.extend(["--" + key, tools[key]])
    records = []
    with (out / "runtime.log").open("xb") as log, subprocess.Popen(
            command, cwd=out, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=log, encoding="utf-8", creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
    ) as child:
        waiting = False
        try:
            for n, advance in ((1, "next"), (2, "reset")):
                status = child.stdout.readline().strip()
                require(status == f"READY F04 {n}", "Window did not open. See runtime.log")
                waiting = True
                require(n == 2 or not (native / "round-2").exists(), "Premature second window")
                front = out / f"front-{n}"
                record = project(native, front, n)
                save(out / f"index-{n}.json", record)
                records.append(digest(out / f"index-{n}.json"))
                print("OPEN F04", n, front, flush=True)
                if args.pause:
                    response = input(f"Type {advance} to continue, or stop to end early: ")
                    require(response.strip() == advance, "Operator stopped the session")
                require(inventory(front) == record["files"], "Collection changed")
                child.stdin.write(advance + "\n")
                child.stdin.flush()
                waiting = False
            require(child.stdout.readline().strip() == "VERIFIED F04", "See runtime.log")
        finally:
            # No host-wide cleanup. The isolated session shuts down its own roles on reset or EOF.
            if waiting and child.poll() is None:
                try:
                    child.stdin.write("reset\n")
                    child.stdin.flush()
                except BrokenPipeError:
                    pass
            child.stdin.close()
            child.stdout.read()
            child.wait()
    require(child.returncode == 0, "Runtime failed")
    shutdown = read(native / "shutdown.json")
    require(shutdown["temporary_removed"] and not any(shutdown["exit"].values()), "Worker shutdown")
    files = inventory(native)
    signature = files.pop("files.json")
    require(files == read(native / "files.json"), "Native manifest mismatch")
    return {"case": "F04", "windows": records, "native": signature, "image": args.image,
            "base": BASE_HASH, "overlay": OVERLAY_HASH}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Read and check input files only")
    parser.add_argument("--out", type=Path, help="New local directory for this run")
    parser.add_argument("--image", help="Trusted local Linux image ID (sha256: plus 64 hex digits)")
    parser.add_argument("--engine", choices=("dockerDesktopLinuxEngine", "docker_engine"),
                        default="dockerDesktopLinuxEngine", help="Local Docker named pipe")
    parser.add_argument("--pause", action="store_true", help="Wait for input in each window")
    names = ("node", "go", "zig", "openssl", "docker")
    for name in names:
        parser.add_argument("--" + name, default=name)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "Use python -I -B")
    selected = sources()
    if args.check:
        print("F04 source integrity OK. No services started.")
        return
    require(sys.platform == "win32", "Use Windows x64 with a local Linux container engine")
    require(args.image and re.fullmatch(r"sha256:[0-9a-f]{64}", args.image), "Use a full image ID")
    require(args.out and not str(args.out).startswith("\\\\"), "Choose a local directory")
    out = args.out.resolve()
    require(not set('*?[],"').intersection(str(out)) and not str(out).startswith("\\\\"),
            "Choose a plain local path")
    require(not out.is_relative_to(BASE) and not out.is_relative_to(HERE.parent)
            and not out.exists(), "Use a new directory outside environments and scenarios")
    tools = {name: tool(getattr(args, name)) for name in names}
    out.mkdir(parents=True, exist_ok=False)
    try:
        with tempfile.TemporaryDirectory(prefix="kit-", dir=out) as scratch:
            stage(selected, Path(scratch))
            result = session(out, Path(scratch), args, tools)
        save(out / "complete.json", result)
        print("COMPLETE F04", out)
    except BaseException as exc:
        save(out / "incomplete.json", {"case": "F04", "error": type(exc).__name__})
        raise


if __name__ == "__main__":
    main()
