"""Shared Linux amd64 environment interface for additional benchmark workflows."""
import importlib.util
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def derive_base(repository: Path, stage: Path) -> Path:
    """Create a fresh, verified base runtime outside its immutable source."""
    require(sys.platform == "linux" and platform.machine() in ("x86_64", "amd64"),
            "The Linux profile requires Linux amd64")
    repository = Path(repository).resolve(strict=True)
    stage = Path(stage).resolve()
    spec = importlib.util.spec_from_file_location("bench_portable_prepare", repository / "portable/prepare.py")
    require(spec is not None and spec.loader is not None, "Missing portable source adapter")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.derive(repository, stage)


def resolve_tools(**values):
    require(set(values) == {"go", "cc", "node", "openssl"}, "Expected Linux toolchain")
    tools = {}
    for name, value in values.items():
        path = Path(shutil.which(str(value)) or value).resolve(strict=True)
        require(path.is_file() and os.access(path, os.X_OK), f"Trusted executable required: {name}")
        tools[name] = str(path)
    return tools


def native_command(stage: Path, case: str, out: Path, tools: dict, operation="start", jobs=1):
    """Build the actual native command; out is the directory above the case."""
    stage = Path(stage).resolve(strict=True)
    require(operation in {"start", "accept", "verify"}, "Unsupported runtime operation")
    require(case in json.loads((stage / "catalog.json").read_bytes()), "Unknown institution")
    profile = json.loads((stage / "portable-profile.json").read_bytes())
    require(profile["native"]["os"] == "linux" and profile["native"]["arch"] == "amd64",
            "Unexpected platform evidence profile")
    command = [sys.executable, "-I", "-B", "-X", "utf8", str(stage / "launch.py"),
               operation, case, "--out", str(Path(out).resolve()), "--jobs", str(jobs)]
    for name in ("go", "cc", "node", "openssl"):
        command += ["--" + name, str(tools[name])]
    return command


def clean_environment(scratch: Path, tools: dict):
    """A private local toolchain environment; no inherited tokens or credentials."""
    scratch = Path(scratch).resolve(strict=True)
    require(scratch.is_dir(), "Private scratch directory required")
    paths = list(dict.fromkeys(str(Path(v).parent) for v in tools.values())) + ["/usr/bin", "/bin"]
    return {"HOME": str(scratch), "TMPDIR": str(scratch), "TMP": str(scratch),
            "TEMP": str(scratch), "PATH": os.pathsep.join(paths), "LC_ALL": "C.UTF-8",
            "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off"}


def process_options():
    return {"start_new_session": True}


def verify_native(stage: Path, case: str, out: Path, tools: dict):
    """Independent verifier of both completed rounds and exact runtime profile."""
    stage, out = Path(stage).resolve(strict=True), Path(out).resolve(strict=True)
    result = subprocess.run(native_command(stage, case, out, tools, "verify"),
                            check=True, capture_output=True, text=True, encoding="utf8",
                            env=clean_environment(out, tools))
    require(result.stdout.strip() == f"VERIFIED {case}", "Independent native verification failed")
    return None
