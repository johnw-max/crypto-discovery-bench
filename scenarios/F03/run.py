"""F03: custody, cash receipts, close of business and a recovery rehearsal.

Use a local Windows x64 host. Supply trusted Linux/amd64 Node and Python images
already present on your local engine. The Python image must include OpenSSL.
The Node image must provide its built-in SQLite module. The engine must support internal
bridge networks, read-only bind mounts and per-process resource limits.
The tool never pulls images. Do not share output directories or runtime keys.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASE_SHA256 = "d64944959819bc7921ab4eee0d7545a854749d34cf1804b6e85a0a8734c3212a"
OVERLAY_SHA256 = "dae714601c30106acbf3754de9ae0bbcb17a1f9b9188e93bd052bb4ca526e64f"
TOOLS = ("go", "node", "zig", "openssl", "docker")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_file(root, name):
    path = root / name
    require(path.resolve() == path and path.is_relative_to(root)
            and path.is_file() and not path.is_symlink(), f"Invalid source path: {name}")
    return path.read_bytes()


def load_inputs(base, overlay):
    base_raw = read_file(base, "manifest.json")
    patch_raw = read_file(overlay, "overlay.json")
    require(digest(base_raw) == BASE_SHA256, "Use the matching environments/ tree")
    require(digest(patch_raw) == OVERLAY_SHA256, "Check the scenario manifest")
    files = {}
    for folder, manifest in ((base, json.loads(base_raw)), (overlay / "overlay", json.loads(patch_raw))):
        for name, sha in manifest.items():
            data = read_file(folder, name)
            require(digest(data) == sha, f"Changed file: {name}")
            files[name] = data
    return files


def stage(files, destination):
    destination.mkdir()
    for name, data in files.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    manifest = {name: digest(data) for name, data in files.items()}
    raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf8")
    with (destination / "manifest.json").open("xb") as stream:
        stream.write(raw)
    return digest(raw)


def local_path(path):
    where = Path(os.path.abspath(path))
    require(where.drive.endswith(":") and where.is_absolute(), "Use local paths")
    if os.name == "nt":
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(str(where.anchor)) == 3, "Use a local fixed drive")
    require(where.resolve() == where, f"Use a path without links: {where}")
    return where


def executable(tool, value):
    if value:
        path = local_path(value)
    else:
        located = shutil.which(tool + ".exe")
        require(located, f"Specify --{tool} with the path of the local executable")
        path = local_path(located)
    require(path.is_file() and path.suffix.lower() == ".exe", f"Invalid executable for {tool}")
    if tool in {"go", "zig", "docker"}:
        require(path.name.lower() == tool + ".exe", f"Use the local {tool}.exe")
    return str(path)


def engine(pipe, node, python):
    require(pipe and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", pipe)
            and ".." not in pipe, "Supply --pipe NAME for a local Docker engine")
    for kind, image in [("node", node), ("python", python)]:
        require(image and re.fullmatch("sha256:[0-9a-f]{64}", image),
                f"Supply a local --{kind}-image by full image ID")
    require(node != python, "Supply separate Node and Python images")
    return {"F03_PIPE": pipe, "F03_NODE_IMAGE": node, "F03_PYTHON_IMAGE": python}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private directory outside this checkout")
    parser.add_argument("--assemble-only", action="store_true", help="assemble and check sources only")
    parser.add_argument("--pause", action="store_true",
                        help="type next after READY F03 1 and reset after READY F03 2")
    for tool in TOOLS:
        parser.add_argument("--" + tool, help=f"local {tool} executable (defaults to PATH)")
    parser.add_argument("--pipe", help="local Linux engine pipe name only")
    parser.add_argument("--node-image", help="local sha256 image ID for Node 24")
    parser.add_argument("--python-image", help="local sha256 image ID for Python 3.12+ and OpenSSL 3")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "Use python -I -B")
    require(not args.pause or not args.assemble_only, "Choose assembly or a live pause")
    path = args.out
    if os.name == "nt":
        path = local_path(path)
    else:
        require(args.assemble_only, "Live runs require Windows x64")
    require(not os.path.lexists(path), "Output already exists")
    out = path.resolve()
    require(out.parent.is_dir() and not out.is_relative_to(ROOT), "Use an existing parent outside this checkout")
    require(not any(c in str(out) for c in (",", '"', "\n", "\r")), "Invalid bind mount path")
    files = load_inputs(ROOT / "environments", HERE)
    if args.assemble_only:
        print("Assembled environment manifest SHA-256", stage(files, out))
        return
    require(sys.version_info >= (3, 12) and sys.maxsize > 2**32, "Use Python 3.12+ x64")
    env = engine(args.pipe, args.node_image, args.python_image)
    tools = {k: executable(k, getattr(args, k)) for k in TOOLS}
    env["F03_DOCKER"] = tools.pop("docker")
    env.update({k: v for k, v in os.environ.items() if k.upper() in
                ("SYSTEMROOT", "WINDIR", "PATHEXT", "SYSTEMDRIVE", "COMSPEC")})
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=out, prefix="session-") as work:
        source = Path(work) / "kit"
        print("Session manifest SHA-256", stage(files, source), flush=True)
        profile = Path(work) / "engine"
        profile.mkdir()
        env.update(HOME=work, USERPROFILE=work, TMP=work, TEMP=work, F03_CLIENT_DIR=str(profile))
        command = [sys.executable, "-I", "-B", "-X", "utf8", source / "launch.py",
                   "start" if args.pause else "accept", "F03", "--out", out]
        for name, value in tools.items():
            command.extend(("--" + name, value))
        subprocess.run(command, cwd=work, env=env, check=True)


if __name__ == "__main__":
    main()
