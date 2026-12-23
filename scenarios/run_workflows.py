"""Run one synthetic two-window workflow alongside the repository's local environment."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCENARIOS = Path(__file__).resolve().parent
ROOT = SCENARIOS.parent
NATIVE = ROOT / "environments"
CASES = ("M01", "M02", "M03", "M04", "R01", "L01")
TOOLS = ("node", "go", "zig", "openssl")
BASE_SHA256 = "d70df744cf6d0de962b42071d72faec520d578bc81ca029fadd3274f7dd5e50b"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_bytes())


def sha256(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def verify_files(folder, hashes):
    require(folder.resolve() == folder, f"Use a local directory without links: {folder}")
    for name, digest in hashes.items():
        file = folder / name
        require(file.resolve() == file and file.is_relative_to(folder)
                and file.is_file(), f"Missing file or invalid path: {name}")
        require(sha256(file) == digest, f"File changed: {name}")


def check_sources(case):
    folder = SCENARIOS / case
    require(case in CASES and folder.resolve() == folder, "Invalid scenario")
    require(sha256(NATIVE / "manifest.json") == BASE_SHA256,
            "The environment differs from this scenario release.")
    manifest = load(NATIVE / "manifest.json")
    verify_files(NATIVE, manifest)
    kit = load(folder / "kit.lock.json")
    require({"run.mjs", "basis.json"} <= kit.keys(), "Incomplete scenario manifest")
    verify_files(folder, kit)
    for name, digest in load(folder / "basis.json").items():
        target = BASE_SHA256 if name == "manifest.json" else manifest.get(name)
        require(target == digest, f"Unexpected environment dependency: {name}")
    return folder


def output_path(value):
    raw = Path(value).expanduser()
    require(not os.path.lexists(raw) and raw.name not in {"", ".", ".."},
            "Choose a new output directory. Existing runs cannot be reused.")
    parent = raw.parent.resolve(strict=True)
    require(parent.is_dir(), "The output parent must be an existing directory.")
    out = parent / raw.name
    require(not out.is_relative_to(ROOT), "Place the output outside the repository.")
    require(not os.path.lexists(out), "The output directory already exists.")
    return out


def tools_for(args):
    paths = {"python": Path(sys.executable).resolve(strict=True)}
    for name in TOOLS:
        path = getattr(args, name)
        if not path:
            path = shutil.which(name)
            require(path, f"Supply --{name} with the path to a trusted executable.")
        file = Path(path).expanduser().resolve(strict=True)
        require(file.is_file() and file.name.lower() == name + ".exe",
                f"Expected {name}.exe for --{name}.")
        paths[name] = file
    return {key: [str(file), sha256(file)] for key, file in paths.items()}


def command(case, folder, out, tools, tools_file, pause):
    argv = [tools["node"][0], "--no-warnings", str(folder / "run.mjs"),
            "field", str(NATIVE), str(out)]
    if case == "M01":
        for name in ("python", "node", "go", "openssl", "zig"):
            argv += ["--" + name, tools[name][0]]
    else:
        argv.append(str(tools_file))
    if pause:
        argv.append("--pause")
    return argv


def read_receipt(case, folder, out):
    receipt = load(out / "receipt.json")
    require(receipt.get("mode") == "field" and
            receipt.get("nativeVerified", receipt.get("native")) is True,
            "No completed native run was recorded.")
    require(receipt["kit"] == sha256(folder / "kit.lock.json"),
            "The scenario changed during the run.")
    records = receipt.get("inventory") or receipt.get("manifest") or receipt.get("files")
    native = f"native/{case}/files.json"
    require(native in records, "The native receipt is missing.")
    verify_files(out, records)
    verify_files(out / "native" / case, load(out / native))
    for step in (1, 2):
        require((out / "native" / case / f"round-{step}" / "scope.json").is_file(),
                "A window has no native scope file.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("case", choices=CASES, metavar="CASE", help=", ".join(CASES))
    parser.add_argument("--out", required=True, metavar="DIR",
                        help="New directory outside this checkout, with an existing parent.")
    parser.add_argument("--pause", action="store_true",
                        help="Wait for next in window 1 and reset in window 2.")
    for name in TOOLS:
        parser.add_argument("--" + name, metavar="EXE", help=f"Path to {name}.exe, otherwise use PATH.")
    args = parser.parse_args()
    try:
        out = output_path(args.out)
        require(sys.platform == "win32", "The native environment requires Windows x64.")
        folder = check_sources(args.case)
        tools = tools_for(args)
        # The environment enforces its own compiler hashes. This temporary handoff
        # contains the paths and hashes of the tools selected for this run only.
        with tempfile.TemporaryDirectory(prefix="workflow-tools-", dir=out.parent) as work:
            binding = Path(work) / "tools.json"
            binding.write_text(json.dumps(tools), encoding="utf-8")
            argv = command(args.case, folder, out, tools, binding, args.pause)
            env = {key: value for key, value in os.environ.items()
                   if key.upper() in {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH",
                                      "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "HOME"}}
            subprocess.run(argv, cwd=folder, env=env, check=True)
        read_receipt(args.case, folder, out)
    except subprocess.CalledProcessError as exc:
        parser.exit(1, f"Workflow stopped with exit code {exc.returncode}. Keep its output for diagnosis.\n")
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.exit(1, f"Cannot complete the workflow: {exc}\n")
    print(f"{args.case} completed both windows. Receipt: {out / 'receipt.json'}")


if __name__ == "__main__":
    main()
