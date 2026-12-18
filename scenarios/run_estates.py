"""Build one isolated application tree with its matching runtime and public inputs."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "environments"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validated(path):
    require(not path.is_symlink() and not path.is_junction(), "linked path")
    require(path.is_file(), "missing file " + path.name)
    return path.read_bytes()


def compose(case, staging):
    src = HERE / case
    expected = json.loads(validated(src / "sources.json"))
    public = json.loads(validated(BASE / "manifest.json"))
    root = staging / "environments"
    for name, pin in expected.items():
        rel = Path(name)
        require(name and not rel.is_absolute() and ".." not in rel.parts and ":" not in name
                and rel.as_posix() == name, "relative input required")
        source = BASE if public.get(name) == pin else src / "application"
        require((source / rel).resolve().is_relative_to(source.resolve()), "outside source directory")
        data = validated(source / rel)
        require(digest(data) == pin, "upstream source changed: " + name)
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as f:
            f.write(data)
    (root / "manifest.json").write_bytes(validated(src / "sources.json"))
    for name in ("project.py", "ordinary-allow.json"):
        (staging / name).write_bytes(validated(src / name))
    require(list(json.loads(validated(root / "catalog.json"))) == [case], "wrong environment")
    return root


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("C01", "T02", "R03"))
    parser.add_argument("--out", type=Path, required=True, help="new local folder outside this checkout")
    parser.add_argument("--pause", action="store_true", help="wait for an observer at each window")
    parser.add_argument("--prepare-only", action="store_true", help="verify and assemble source without starting services")
    for tool in ("node", "go", "zig", "openssl"):
        parser.add_argument("--" + tool, default=tool)
    a = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "use python -I -B")
    out = a.out.resolve()
    require(not out.exists() and not out.is_relative_to(HERE.parent), "choose a new external output directory")
    out.mkdir(parents=True)
    stage = out / "source"
    kit = compose(a.case, stage)
    if a.prepare_only:
        print("ASSEMBLED", a.case)
        return
    require(os.name == "nt", "builds require Windows x64")
    spec = importlib.util.spec_from_file_location("projection", stage / "project.py")
    projection = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(projection)
    native = out / "native" / a.case
    args = [sys.executable, "-I", "-B", "-X", "utf8", kit / "launch.py",
            "start", a.case, "--out", native.parent, "--jobs", "1"]
    for tool in ("node", "go", "zig", "openssl"):
        name = getattr(a, tool)
        path = Path(shutil.which(name) or name).resolve(strict=True)
        require(path.is_file(), "tool not found: " + name)
        args.extend(["--" + tool, path])
    env = {k: v for k, v in os.environ.items() if k.upper() in
           ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATHEXT")}
    tmp = out / "temp"
    tmp.mkdir()
    env.update({k: str(tmp) for k in ("TEMP", "TMP", "HOME", "USERPROFILE")})
    record = []
    with (out / "runtime.stderr").open("xb") as log, subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, cwd=out, env=env,
        encoding="utf8", text=True
    ) as proc:
        try:
            for n, action in ((1, "next"), (2, "reset")):
                require(proc.stdout.readline().strip() == f"READY {a.case} {n}", "environment not ready")
                view = out / f"front-{n}"
                scope = projection.projected(native, n, view)
                projection.validate(view, scope)
                print(f"READY {a.case} {n}   {view}", flush=True)
                if a.pause:
                    print(f"Enter {action} to continue.", flush=True)
                    require(input().strip() == action, "cancelled")
                projection.validate(view, scope)
                require(proc.poll() is None, "window closed early")
                record.append(digest((view / "scope.json").read_bytes()))
                proc.stdin.write(action + "\n")
                proc.stdin.flush()
            require(proc.stdout.readline().strip() == "VERIFIED " + a.case, "missing completion")
        finally:
            proc.stdin.close()
            proc.stdout.read()
    require(proc.returncode == 0, "runtime error")
    cleanup = json.loads((native / "shutdown.json").read_bytes())
    require(cleanup["temporary_removed"] and not any(cleanup["exit"].values()), "incomplete shutdown")
    with (out / "completed.json").open("x", encoding="utf8") as f:
        json.dump(dict(case=a.case, windows=record, source=digest((kit / "manifest.json").read_bytes()),
                       evidence=digest((native / "files.json").read_bytes())), f, indent=2)
    print("VERIFIED", a.case)


if __name__ == "__main__":
    run()
