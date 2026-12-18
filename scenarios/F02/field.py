"""Start or verify one locally assembled acquiring environment. No automatic collection."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
if not (__debug__ and sys.dont_write_bytecode and sys.flags.isolated
        and sys.version_info >= (3, 12)):
    raise SystemExit("Use Python 3.12+ with -I -B.")
sys.path.insert(0, str(HERE))
import assemble


def require(value, problem):
    if not value:
        raise SystemExit(problem)


def digest(data):
    return sha256(data).hexdigest()


def save(path, value):
    with path.open("xb") as stream:
        stream.write((json.dumps(value, indent=2) + "\n").encode())


def command_line():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "start", "verify"))
    parser.add_argument("--base", type=Path, required=True)
    for name in ["out", "suppliers", "docker", "node", "go", "zig", "openssl"]:
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--docker-sha256")
    parser.add_argument("--python-image")
    parser.add_argument("--node-image")
    return parser.parse_args()


def environment(folder):
    values = {k: v for k, v in os.environ.items()
              if k.upper() in ("WINDIR", "SYSTEMDRIVE", "SYSTEMROOT", "PATHEXT")}
    for k in ("HOME", "USERPROFILE", "TMP", "TEMP"):
        values[k] = str(folder)
    return values


def inspect_images(args, env):
    for image in (args.python_image, args.node_image):
        proc = subprocess.run(
            [args.docker, "--host", "npipe:////./pipe/dockerDesktopLinuxEngine",
             "image", "inspect", image], env=env, capture_output=True, timeout=20, check=True)
        info, = json.loads(proc.stdout)
        cfg = info["Config"]
        require(info["Id"] == image and info["Os"] == "linux"
                and info["Architecture"] == "amd64" and not cfg.get("Volumes")
                and not cfg.get("Healthcheck") and not cfg.get("ExposedPorts")
                and (image != args.python_image or not cfg.get("Entrypoint")),
                "Use the declared local Linux images without volumes, ports or extra services.")


def main():
    args = command_line()
    base = assemble.local(args.base)
    plan, files = assemble.inputs(base)
    require(plan["case"] == "F02" and set(plan["install"]) == {
        "f02-assets/capture-export.exe", "f02-assets/partner-normalizer.exe"
    }, "Wrong environment.")
    if args.operation == "check":
        print("F02 source inputs verified. No tools, images, deployment or services checked.")
        return
    require(os.name == "nt" and args.out and args.suppliers,
            "Provide an external --out and a fresh --suppliers build on Windows.")
    home = assemble.local(args.out)
    require(not any(home.is_relative_to(p) for p in
                    (HERE, base, assemble.local(args.suppliers)))
            and "," not in str(home) and home.parent.is_dir(),
            "Use a separate local directory with an existing parent and no commas.")
    preparing = args.operation == "start"
    require(not home.exists() if preparing else home.is_dir(),
            "Use a new output for start or the original output for verify.")
    tools = []
    for name in ("go", "zig", "node", "openssl"):
        path = getattr(args, name)
        require(path and path.is_absolute() and path.name.lower() == name + ".exe"
                and assemble.local(path).is_file(), "Provide a trusted --" + name + " path.")
        tools.extend(["--" + name, assemble.local(path)])
    assemble.attach(args, plan, files)
    expected = {k: digest(v) for k, v in sorted(files.items())}
    kit = home / "kit"
    records = home / "observations"
    run = records / "F02"
    receipt = {
        "case": "F02", "python": sys.version.split()[0], "supplier_bom": assemble.BOM,
        "tools": {p.name: digest(p.read_bytes()) for p in tools[1::2]},
        "docker": args.docker_sha256.lower(), "images": [args.node_image, args.python_image],
        "source": assemble.PLAN, "base": assemble.BASE,
        "launcher": digest(Path(__file__).read_bytes()),
        "assembly": digest((HERE / "assemble.py").read_bytes()),
    }
    env = environment(home)
    if preparing:
        home.mkdir()
        save(home / "inputs.json", receipt)
        args.out = kit
        assemble.stage(args, files)
    else:
        require(receipt == json.loads(assemble.local(home / "inputs.json").read_bytes()),
                "Inputs have changed.")
        require(assemble.local(run).is_dir() and (run / "files.json").is_file(),
                "No complete pair of observations.")
    # Check against trusted sources again before executing any staged program.
    actual = {p.relative_to(kit).as_posix(): digest(assemble.local(p).read_bytes())
              for p in kit.rglob("*") if p.is_file()}
    manifest = actual.pop("manifest.json", None)
    require(manifest and actual == expected
            and json.loads((kit / "manifest.json").read_bytes()) == expected, "Kit changed.")
    command = [sys.executable, "-I", "-B", "-X", "utf8", kit / "launch.py"]
    if preparing:
        inspect_images(args, env)
        print("At READY 1 use next to advance or reset to end early. At READY 2 use reset.",
              flush=True)
        print("Scope:", run / "round-N" / "scope.json", flush=True)
        subprocess.run([*command, "start", "F02", "--out", records, *tools],
                       env=env, check=True)
        if (run / "partial.json").is_file():
            raise SystemExit("Stopped after the first window. Incomplete result retained.")
    subprocess.run([*command, "verify", "F02", "--out", records, *tools],
                   env=env, check=True)
    if preparing:
        save(home / "completed.json", {
            "kit_manifest": manifest, "files": digest((run / "files.json").read_bytes()),
            "shutdown": digest((run / "shutdown.json").read_bytes()),
        })
    else:
        require(json.loads((home / "completed.json").read_bytes()) == {
            "kit_manifest": manifest, "files": digest((run / "files.json").read_bytes()),
            "shutdown": digest((run / "shutdown.json").read_bytes()),
        }, "Completion record mismatch.")


if __name__ == "__main__":
    main()
