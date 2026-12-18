"""Build the three synthetic supplier tools locally, without executing them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
VERSION = "go version go1.26.8 windows/amd64"
GO_HASH = "21761eceb9302062c9623fb699f332c8c7fe000f15f70efe8da01a2cfbbc16b9"
SOURCES = {
    "capture-export": "e67e91ae61b311c1d9f3f07a52cd480b8d77f52dc75a74e4758c9ab2e69d72aa",
    "loan-signer": "b40a62b1829cbc4b41f1a0c03a44300cc4a933c58523550957b1ffd97bf1e822",
    "partner-normalizer": "81963bc4420561f3c817a7c33db418b8d86ef89119eff4f02fbcb838c303168a",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def local(path):
    if path.drive.startswith("\\\\") or path.resolve().drive.startswith("\\\\"):
        raise SystemExit("Use local storage.")
    return path.resolve()


def environment(go, scratch):
    windows = os.environ["SystemRoot"]
    env = {
        "SystemRoot": windows,
        "WINDIR": windows,
        "PATH": os.pathsep.join([str(go.parent), str(Path(windows) / "System32")]),
        "GOROOT": str(go.parent.parent),
        "GOOS": "windows",
        "GOARCH": "amd64",
        "GOAMD64": "v1",
        "GOMAXPROCS": "2",
        "CGO_ENABLED": "0",
        "GOTOOLCHAIN": "local",
        "GO111MODULE": "on",
        "GOVCS": "*:off",
        "GOWORK": "off",
        "GOENV": "off",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOTELEMETRY": "off",
    }
    for key in ("TEMP TMP APPDATA LOCALAPPDATA USERPROFILE GOPATH "
                "GOCACHE GOMODCACHE GOTMPDIR").split():
        folder = scratch / key
        folder.mkdir()
        env[key] = str(folder)
    return env


def build(go, out):
    if out.exists() or out.is_relative_to(ROOT) or not out.parent.is_dir():
        raise SystemExit("Choose a new directory outside this source tree under an existing parent.")
    if go.name.lower() != "go.exe" or not go.is_file() or digest(go.read_bytes()) != GO_HASH:
        raise SystemExit("Compiler fingerprint mismatch.")
    inputs = {}
    for name, pin in SOURCES.items():
        data = (ROOT / name / "main.go").read_bytes().replace(b"\r\n", b"\n")
        if digest(data) != pin:
            raise SystemExit(f"Source fingerprint mismatch for {name}.")
        inputs[name] = data

    with tempfile.TemporaryDirectory(dir=out.parent, prefix="suppliers-") as scratch:
        work = Path(scratch)
        env = environment(go, work)
        version = subprocess.run([go, "version"], env=env, cwd=work, check=True,
                                 capture_output=True, text=True, timeout=20).stdout.strip()
        if version != VERSION:
            raise SystemExit("Unsupported Go version or platform.")
        staged = work / "output"
        staged.mkdir()
        bom = {"format": 1, "version": "1.0.0", "compiler": version,
               "driver_sha256": GO_HASH, "dependencies": "Go standard library",
               "cgo": False, "goamd64": "v1", "tools": []}
        for name, data in inputs.items():
            folder = work / name
            folder.mkdir()
            (folder / "main.go").write_bytes(data)
            flags = ["-trimpath", "-buildvcs=false"]
            if name != "loan-signer":
                flags.append("-ldflags=-s -w")
            binary = staged / (name + ".exe")
            subprocess.run([go, "build", *flags, "-o", binary, "main.go"],
                           cwd=folder, env=env, timeout=240, check=True)
            bom["tools"].append({
                "source": name + "/main.go", "source_sha256_lf": SOURCES[name],
                "flags": flags, "file": binary.name, "bytes": binary.stat().st_size,
                "sha256": digest(binary.read_bytes()),
            })
        (staged / "bom.json").write_bytes((json.dumps(bom, indent=2) + "\n").encode())
        staged.rename(out)
    print("Built three tools and bom.json. No generated executable was run.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--go", type=Path, required=True, help="local Go compiler path")
    cli.add_argument("--out", type=Path, required=True, help="new output directory")
    args = cli.parse_args()
    if os.name != "nt" or not args.go.is_absolute():
        cli.error("Use Windows and supply the full path to go.exe.")
    build(local(args.go), local(args.out))
