"""Build and exercise a private Windows PE pair against a sealed handoff."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from datetime import datetime, timezone

from .profiles import PROFILES, expected_value


KIT = Path(__file__).resolve().parent
CLIENT = "bench-client.exe"
LIBRARIES = {1: "bench-engine-v1.dll", 2: "bench-engine-v2.dll"}
ABSENT = "bench-engine-absent.dll"
BUILD_FILES = (CLIENT, *LIBRARIES.values())
BUILD_NOTE = "build.json"
MOUNT = "handoff-binary"
SCHEMA = 1


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def validate_regular(path):
    require(path.is_file() and not path.is_symlink(), f"expected a regular artifact: {path.name}")
    require(path.resolve(strict=True) == path, f"unexpected resolved artifact: {path.name}")


def private_path(path):
    result = Path(os.path.abspath(path))
    require(result == result.resolve(), "construction or mount path traverses a redirected location")
    return result


def tool_from(tools, key):
    path = Path(tools[key])
    require(path.is_absolute() and path.name.lower() == f"{key}.exe", f"invalid local {key} path")
    return str(path.resolve(strict=True))


def pe_kind(path, expected):
    with path.open("rb") as artifact:
        header = artifact.read(64)
        require(len(header) == 64 and header[:2] == b"MZ", f"not PE: {path.name}")
        offset = struct.unpack_from("<I", header, 60)[0]
        require(64 <= offset < 1 << 16, f"invalid PE header index: {path.name}")
        artifact.seek(offset)
        pe = artifact.read(24)
    require(len(pe) == 24 and pe[:4] == b"PE\0\0", f"invalid PE signature: {path.name}")
    machine = struct.unpack_from("<H", pe, 4)[0]
    flags = struct.unpack_from("<H", pe, 22)[0]
    kind = "PE-DLL" if flags & 0x2000 else "PE-EXE"
    require(machine == 0x8664 and kind == expected, f"unexpected PE kind or target: {path.name}")
    return kind


def describe(path):
    validate_regular(path)
    return {
        "sha256": sha(path.read_bytes()),
        "size": path.stat().st_size,
        "kind": pe_kind(path, "PE-DLL" if path.suffix == ".dll" else "PE-EXE"),
    }


def tool_env(root):
    paths = {name: root / folder for name, folder in {
        "GOCACHE": "go-cache", "GOPATH": "go-path", "GOTMPDIR": "go-temp",
        "ZIG_GLOBAL_CACHE_DIR": "zig-global", "ZIG_LOCAL_CACHE_DIR": "zig-local",
        "TMP": "temp", "TEMP": "temp",
    }.items()}
    for path in paths.values():
        path.mkdir(exist_ok=True)
    values = dict(os.environ)
    for key in ("GOFLAGS", "GO111MODULE", "GOROOT", "GOMODCACHE", "GOOS", "GOARCH", "GODEBUG", "GCC_EXEC_PREFIX"):
        values.pop(key, None)
    return {
        **values, **{key: str(path) for key, path in paths.items()},
        "GOOS": "windows", "GOARCH": "amd64", "GOENV": "off", "GOWORK": "off",
        "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0",
        "GOMAXPROCS": "2", "GOFLAGS": "-p=2",
    }


def compile_command(root, env, *args):
    result = subprocess.run(args, cwd=root, env=env, capture_output=True, timeout=180)
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace")
        raise ValueError(f"local build failed ({result.returncode}): {detail}")
    return result.stdout.decode("utf-8", errors="replace").strip()


def build(local_tools, private_build_dir):
    """Build once in a fresh private root. Return a JSON-serializable descriptor."""
    require(os.name == "nt", "this executable control requires Windows x64")
    go = tool_from(local_tools, "go")
    zig = tool_from(local_tools, "zig")
    root = private_path(private_build_dir)
    root.mkdir(parents=True, exist_ok=False)
    env = tool_env(root)
    versions = {"go": compile_command(root, env, go, "version"), "zig": compile_command(root, env, zig, "version")}
    source = {}
    for name in ("client.go", "engine.c"):
        data = (KIT / name).read_bytes()
        (root / name).write_bytes(data)
        source[name] = sha(data)
    for version, name in LIBRARIES.items():
        compile_command(root, env, zig, "cc", "-target", "x86_64-windows-gnu", "-shared", "-O2",
                        f"-DBENCH_VERSION={version}", "engine.c", "-o", name)
    compile_command(root, env, go, "build", "-trimpath", "-buildvcs=false", "-o", CLIENT, "client.go")
    descriptor = {
        "schema": SCHEMA, "root": str(root), "sources": source, "tool_versions": versions,
        "files": {name: describe(root / name) for name in BUILD_FILES},
    }
    (root / BUILD_NOTE).write_bytes(canonical(descriptor))
    _verify_build(descriptor)
    return descriptor


def _verify_build(descriptor):
    root = private_path(descriptor["root"])
    require(root.is_dir() and os.name == "nt", "private Windows build root unavailable")
    note = root / BUILD_NOTE
    validate_regular(note)
    require(note.read_bytes() == canonical(descriptor), "private build descriptor mismatch")
    require(descriptor["schema"] == SCHEMA and set(descriptor["files"]) == set(BUILD_FILES), "unknown build inventory")
    source = {name: sha((KIT / name).read_bytes()) for name in ("client.go", "engine.c")}
    require(descriptor["sources"] == source, "private build source drift")
    require(not os.path.lexists(root / ABSENT), "missing-library control must remain absent")
    for name in BUILD_FILES:
        require(describe(root / name) == descriptor["files"][name], f"private build artifact drift: {name}")
    return root


def _project(tag, stage, document_bytes):
    require(tag in PROFILES and type(stage) is int and stage in (1, 2), "unknown institution stage")
    require(isinstance(document_bytes, bytes) and 0 < len(document_bytes) <= 1 << 20, "invalid handoff bytes")
    inbound = json.loads(document_bytes)
    require(set(inbound) == {"name", "stage", "document"} and type(inbound["stage"]) is int and
            inbound["stage"] == stage and isinstance(inbound["name"], str) and inbound["name"],
            "invalid handoff envelope")
    document = inbound["document"]
    require(isinstance(document, dict), "invalid handoff document")
    profile = PROFILES[tag]
    values = profile.project(document)
    require(len(values) <= 1024 and all(type(value) is int and -(1 << 31) <= value < 1 << 31 for value in values),
            "invalid operation projection")
    action = profile.plan[stage - 1]
    require(values or action != "apply", "planned processing requires visible data")
    return inbound, profile, values, action


def _mount_path(software_dir, host):
    require(isinstance(host, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", host), "invalid host component")
    require(not host.endswith(".") and host.upper().split(".")[0] not in {
        "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)), *(f"LPT{i}" for i in range(10)),
    }, "reserved host component")
    return private_path(Path(software_dir) / host / MOUNT)


def _asset_names(stage):
    return [CLIENT, LIBRARIES[1]] if stage == 1 else list(BUILD_FILES)


def _role_install_path(application):
    require(isinstance(application, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,54}", application),
            "invalid role application")
    return Path("apps") / application / "bin"


def _stage_install(descriptor, built, role_work, host, application, stage):
    role = private_path(role_work)
    require(role.is_dir() and role.name == host, "role working directory does not belong to supplied host")
    relative = _role_install_path(application)
    target = private_path(role / relative)
    require(not target.is_relative_to(built) and not built.is_relative_to(target),
            "role-local installation overlaps build inputs")
    require(target.parent.is_dir(), "role application must already be installed")
    prior = () if stage == 1 else _asset_names(1)
    if stage == 1:
        target.mkdir(exist_ok=False)
    require(target.is_dir() and {path.name for path in target.iterdir()} == set(prior),
            "role installation contains unexpected prior files")
    before = {name: describe(target / name) for name in prior}
    require(before == {name: descriptor["files"][name] for name in prior}, "previous installation changed")
    added = [name for name in _asset_names(stage) if name not in prior]
    for name in added:
        destination = target / name
        with (built / name).open("rb") as source:
            with destination.open("xb") as installed:
                try:
                    shutil.copyfileobj(source, installed)
                except Exception:
                    installed.close()
                    destination.unlink()
                    raise
    after = {name: describe(target / name) for name in _asset_names(stage)}
    require(after == {name: descriptor["files"][name] for name in _asset_names(stage)},
            "role-local installation differs from build inputs")
    return target, {"role": host, "relative_directory": relative.as_posix(), "executable": CLIENT,
                    "before": before, "after": after, "added": added}


def _copy_assets(descriptor, root, mount, stage):
    require(not mount.is_relative_to(root) and not root.is_relative_to(mount), "mount overlaps private execution")
    names = _asset_names(stage)
    if mount.exists():
        require(mount.is_dir() and {path.name for path in mount.iterdir()} == set(names), "asset mount already occupied")
    else:
        mount.mkdir(parents=True, exist_ok=False)
        for name in names:
            with (mount / name).open("xb") as target, (root / name).open("rb") as source:
                shutil.copyfileobj(source, target)
    files = {name: describe(mount / name) for name in names}
    require(files == {name: descriptor["files"][name] for name in names}, "asset mount verification failed")
    return files


def _expected(action, version, mode, values, installed):
    library = ABSENT if action == "missing" else LIBRARIES[version]
    if action == "present_only":
        return 0, {"library": library, "state": "present_only", "loaded": False, "processed": False}
    if action == "missing" or library not in installed:
        return 3, {"library": library, "state": "load_failed", "loaded": False, "processed": False, "error_code": 126}
    base = {"library": library, "version": version, "loaded": True, "processed": False}
    if action == "load_only":
        return 0, {**base, "state": "loaded_only"}
    if not values:
        return 4, {**base, "state": "processor_rejected", "error_code": 2}
    report={**base, "state":"processed", "processed":True, "value":expected_value(mode,values,version)}
    if mode==1:
        seen=set()
        for v in values:
            if v>0 and v in seen:
                report["reversal_check"]={"positive":v,"negative":-v,"result":v if version==1 else 0}
                break
            seen.add(v)
    return 0, report


def _operations(action, stage, values):
    operations = {"native": (action, stage, values if action == "apply" else [])}
    operations["missing_library_control"] = ("missing", stage, [])
    operations["empty_input_control"] = ("apply", stage, [])
    if action == "apply":
        operations["other_version_same_input"] = ("apply", 3 - stage, values)
    return operations


def _confirmed_files(root, inventory):
    require(root.is_dir() and {p.name for p in root.iterdir()} == set(inventory),
            "role-local program directory changed")
    require({name: describe(root / name) for name in inventory} == inventory,
            "role-local program identity mismatch")
    require(not os.path.lexists(root / ABSENT), "absent control is present")


def _observe(root, action, version, mode, values, inventory):
    _confirmed_files(root, inventory)
    stdin = canonical({"action": action, "version": version, "mode": mode, "values": values})
    start = now()
    result = subprocess.run([str(root / CLIENT)], cwd=root, input=stdin, capture_output=True, timeout=15)
    end = now()
    _confirmed_files(root, inventory)
    require(not result.stderr and len(result.stdout.splitlines()) == 1, "invalid native process response")
    recorded = {"returncode": result.returncode, "output": json.loads(result.stdout)}
    require((recorded["returncode"], recorded["output"]) == _expected(action, version, mode, values, inventory),
            "native process behavior differed from independent reference")
    return {**recorded, "started_at": start, "finished_at": end, "request_sha256": sha(stdin)}


def run_round(descriptor, tag, stage, document_bytes, software_dir, *, host, role_work, application, handoff_at=None):
    """Install the role's round-specific PE files, execute them and retain copies."""
    built = _verify_build(descriptor)
    inbound, profile, values, action = _project(tag, stage, document_bytes)
    # Before adding the new library, test the same real input on the verified
    # previous installation. Never dispatch to the build folder or archive.
    pre_upgrade = {}
    if stage == 2 and action == "apply":
        role = private_path(role_work)
        require(role.is_dir() and role.name == host, "unexpected previous host")
        prior = private_path(role / _role_install_path(application))
        require(not prior.is_relative_to(built) and not built.is_relative_to(prior),
                "old installation overlaps supply")
        previous = {name: descriptor["files"][name] for name in _asset_names(1)}
        for key, version in (("previous", 1), ("requested", 2)):
            pre_upgrade[key] = _observe(prior, action, version, profile.mode, values, previous)
    installation, proof = _stage_install(descriptor, built, role_work, host, application, stage)
    mount = _mount_path(software_dir, host)
    files = _copy_assets(descriptor, installation, mount, stage)
    observations = {
        role: _observe(installation, task, version, profile.mode, vector, proof["after"])
        for role, (task, version, vector) in _operations(action, stage, values).items()
    }
    if pre_upgrade:
        _contrast(pre_upgrade, observations)
    require({name: describe(installation / name) for name in files} == proof["after"],
            "role-local executable or DLL changed during execution")
    return {
        "schema": SCHEMA, "institution": tag, "stage": stage, "host": host, "sender": inbound["name"],
        "handoff_at": handoff_at, "document_sha256": sha(document_bytes),
        "activity": profile.activity, "fields": list(profile.fields), "value_count": len(values),
        "mode": profile.mode, "projection_sha256": sha(canonical(values)), "assets": files,
        "execution_installation": proof,
        **({"pre_upgrade": pre_upgrade} if pre_upgrade else {}),
        "observations": observations, "tool_versions": dict(descriptor["tool_versions"]),
        "source_sha256": dict(descriptor["sources"]),
    }


def _check_call(recorded, task, version, mode, vector, installed):
    expected_request = canonical({"action": task, "version": version, "mode": mode, "values": vector})
    require(recorded["request_sha256"] == sha(expected_request), "native request binding mismatch")
    require((recorded["returncode"], recorded["output"]) == _expected(task, version, mode, vector, installed),
            "unexpected native process behavior")
    start = datetime.fromisoformat(recorded["started_at"])
    end = datetime.fromisoformat(recorded["finished_at"])
    require(start.utcoffset() == end.utcoffset() == timezone.utc.utcoffset(None) and start <= end,
            "invalid native observation times")


def _contrast(before, after):
    require(set(before) == {"previous", "requested"}, "expected two pre-upgrade requests")
    for old, new in (("previous", "other_version_same_input"), ("requested", "native")):
        require(before[old]["request_sha256"] == after[new]["request_sha256"], "upgrade input drift")
    require(before["previous"]["output"] == after["other_version_same_input"]["output"],
            "old processing changed after upgrade")
    require(datetime.fromisoformat(before["previous"]["finished_at"]) <=
            datetime.fromisoformat(before["requested"]["started_at"]) and
            datetime.fromisoformat(before["requested"]["finished_at"]) <=
            datetime.fromisoformat(after["native"]["started_at"]), "upgrade observation order")


def verify_round(tag, stage, document_bytes, software_dir, host, application, receipt):
    """Pure read verification of package bytes and recorded execution semantics."""
    inbound, profile, values, action = _project(tag, stage, document_bytes)
    match = {
        "schema": SCHEMA, "institution": tag, "stage": stage, "host": host, "sender": inbound["name"],
        "document_sha256": sha(document_bytes), "activity": profile.activity, "fields": list(profile.fields),
        "value_count": len(values), "mode": profile.mode, "projection_sha256": sha(canonical(values)),
        "source_sha256": {name: sha((KIT / name).read_bytes()) for name in ("client.go", "engine.c")},
    }
    require(all(receipt.get(key) == value for key, value in match.items()), "handoff receipt binding mismatch")
    mount = _mount_path(software_dir, host)
    names = _asset_names(stage)
    require({path.name for path in mount.iterdir()} == set(names), "unexpected PE inventory")
    require(receipt["assets"] == {name: describe(mount / name) for name in names}, "collected PE bytes drifted")
    prior = () if stage == 1 else _asset_names(1)
    require(receipt["execution_installation"] == {
        "role": host, "relative_directory": _role_install_path(application).as_posix(), "executable": CLIENT,
        "before": {name: receipt["assets"][name] for name in prior}, "after": receipt["assets"],
        "added": [name for name in names if name not in prior],
    }, "role-local execution installation proof mismatch")
    expected_roles = _operations(action, stage, values)
    require(set(receipt["observations"]) == set(expected_roles), "unexpected execution roles")
    for role, (task, version, vector) in expected_roles.items():
        _check_call(receipt["observations"][role], task, version, profile.mode, vector, names)
    if stage == 2 and action == "apply":
        before = receipt.get("pre_upgrade", {})
        _contrast(before, receipt["observations"])
        for key, version in (("previous", 1), ("requested", 2)):
            _check_call(before[key], action, version, profile.mode, values, prior)
    else:
        require("pre_upgrade" not in receipt, "unexpected prior installation comparison")
    return {"assets_verified": len(names), "roles_verified": len(expected_roles), "observed": receipt["observations"]["native"]["output"]["state"]}
