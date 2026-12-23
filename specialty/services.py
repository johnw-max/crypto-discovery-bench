"""Run the six service-workflow exercises on the Linux amd64 benchmark profile."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import shutil
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import derive_base, native_command, clean_environment, resolve_tools, verify_native

ROOT = HERE.parent
CASES = ("C02", "C03", "C04", "P01", "R04", "T04")
LOCK = HERE / "services-lock.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(folder):
    files = {}
    for p in sorted(folder.rglob("*")):
        require(not p.is_symlink(), "linked source file")
        if p.is_file():
            files[p.relative_to(folder).as_posix()] = digest(p)
    return files


def recipe():
    lock = json.loads(LOCK.read_text(encoding="utf8"))
    original = ROOT / "scenarios/run_services.py"
    require(digest(original) == lock["runner_sha256"], "service runner pin mismatch")
    require(digest(ROOT / "environments/manifest.json") == lock["environment_manifest_sha256"],
            "service environment pin mismatch")
    spec = importlib.util.spec_from_file_location("bench_service_workflow", original)
    require(spec and spec.loader, "service runner missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return lock, module


def source_for(case, out, lock):
    src = ROOT / "scenarios" / case
    pins = json.loads((src / "files.json").read_text(encoding="utf8"))
    original_hash = digest(src / "files.json")
    require(original_hash == lock["scenario_manifests"][case], "scenario manifest pin mismatch")
    require(inventory(src) == {**pins, "files.json": original_hash}, "scenario source changed")
    if case != "T04":
        return src, pins, original_hash, {}
    # T04 specifically binds the installed platform-native generator and journal to
    # signed execution receipts. Its static release is a foreign-format artifact.
    # Derive a separate source tree, retaining the original Windows fixture and all
    # checks; only the locked Linux artifact paths are substituted.
    derived = out / "profile" / "T04"
    shutil.copytree(src, derived)
    modifications = {}
    for rel, row in lock["T04_artifact_adaptation"].items():
        f = derived / rel
        require(digest(f) == row["before_sha256"], "T04 source pin mismatch")
        text = f.read_text(encoding="utf8")
        for old, new, count in row["substitutions"]:
            require(text.count(old) == count, "T04 artifact path scope changed")
            text = text.replace(old, new)
        f.write_bytes(text.encode("utf8"))
        require(digest(f) == row["after_sha256"], "T04 adapted source mismatch")
        modifications[rel] = digest(f)
    derived_pins = {**pins, **modifications}
    (derived / "files.json").write_text(json.dumps(derived_pins, indent=2, sort_keys=True) + "\n", encoding="utf8")
    require(inventory(derived) == {**derived_pins, "files.json": digest(derived / "files.json")},
            "T04 adapted scope changed")
    return derived, derived_pins, original_hash, modifications


def verify_existing(case, out, tools, lock, m):
    """Recheck retained native evidence and declared specialist window identities.

    This is an integrity check of the retained run, not a new live application run
    or an independent verification of a separate collector's findings.
    """
    native = out / "native" / case
    stage = out / "profile" / "environments"
    done = m.read(out / "completed.json")
    require(done["case"] == case and done["evidence_profile"] == "linux-amd64"
            and done["independent_native_verification"] is True, "incorrect completion profile")
    require(done["environment"] == digest(native / "files.json")
            and done["platform_profile"] == digest(stage / "portable-profile.json")
            and done["source_adapter"] == digest(LOCK), "completion profile drift")
    src = ROOT / "scenarios" / case
    original_pins = m.read(src / "files.json")
    original_hash = digest(src / "files.json")
    require(done["scenario"] == original_hash == lock["scenario_manifests"][case]
            and inventory(src) == {**original_pins, "files.json": original_hash}, "scenario drift")
    if case == "T04":
        modifications = {rel: row["after_sha256"] for rel, row in lock["T04_artifact_adaptation"].items()}
        derived = out / "profile" / "T04"
        derived_pins = {**original_pins, **modifications}
        require(done["scenario_adapter"] == modifications and m.read(derived / "files.json") == derived_pins
                and inventory(derived) == {**derived_pins, "files.json": digest(derived / "files.json")},
                "adapted source drift")
    else:
        require(done["scenario_adapter"] == {}, "unrecognized scenario adaptation")
    require(len(done["windows"]) == 2, "incomplete specialist window count")
    for n in (1, 2):
        front = out / f"front-{n}"
        require(inventory(front) == done["windows"][n-1] == m.read(out / f"available-{n}.json"),
                "retained collection identity changed")
        if case == "T04":
            station = m.read(out / f"station-{n}.json")
            event_path = out / "jobs" / f"evidence-{n}.json"
            event = m.read(event_path)
            require(station["n"] == n and event["n"] == n and station["result"]["receipt"] == digest(event_path),
                    "station receipt identity changed")
            for key, pin in event["inputs"].items():
                require(digest(m.safe(native, key)) == pin and digest(m.safe(out / f"frame-{n}", key)) == pin,
                        "station input changed")
            for row in station["install"].values():
                for key, pin in row["files"].items():
                    require(digest(m.safe(front / "collection/workstations", key)) == pin,
                            "station projection changed")
        else:
            recorded = m.read(out / f"window-{n}.json")
            frame = recorded["window"]
            require(frame["round"] == n and frame["inputs"], "invalid window receipt")
            if n == 2:
                require(recorded["firstAnchor"] == digest(out / "window-1.json"), "prior window drift")
            for key, pin in {**frame["inputs"], **frame["meta"]}.items():
                require(digest(m.safe(native, key)) == pin, "window source changed")
            for key, pin in frame["inputs"].items():
                require(digest(m.safe(out / "inputs" / f"w{n}", key)) == pin, "handed-off file changed")
    shutdown = m.read(native / "shutdown.json")
    require(shutdown["temporary_removed"] and not any(shutdown["exit"].values()), "incomplete shutdown")
    if case == "T04":
        closed = m.read(out / "jobs/closed.json")
        require(closed["windows"] == 2 and len(closed["exits"]) == 3 and
                all(x["exit"] == 0 and not x["signal"] for x in closed["exits"]), "incomplete station closure")
    else:
        for name in ("at-1.json", "at-acceptance.json", "at-2.json"):
            require((out / "procedure" / name).is_file(), "missing specialist application receipt")
        if case == "R04":
            require((out / "procedure/at-copy.json").is_file(), "missing final copy receipt")
    verify_native(stage, case, native.parent, tools)
    print("VERIFIED", case)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--out", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pause", action="store_true")
    mode.add_argument("--verify", action="store_true", help="recheck existing completed output without rerunning business workflows")
    for key in ("node", "openssl", "go", "cc"):
        parser.add_argument("--" + key, default="gcc" if key == "cc" else key)
    args = parser.parse_args()
    require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode and __debug__,
            "Use Linux amd64 with python -I -B")
    tools = resolve_tools(**{k: getattr(args, k) for k in ("node", "openssl", "go", "cc")})
    case, out = args.case, args.out.resolve()
    require(not out.is_relative_to(ROOT), "Use an external output directory")
    lock, m = recipe()
    if args.verify:
        return verify_existing(case, out, tools, lock, m)
    require(not out.exists(), "Use a fresh external output directory")
    # Each run owns its writable, independently verified source profile and output.
    out.mkdir(parents=True)
    src, pins, original_hash, modifications = source_for(case, out, lock)
    stage = derive_base(ROOT, out / "profile" / "environments")
    native = out / "native" / case
    tmp = out / "tmp"
    tmp.mkdir()
    env = clean_environment(tmp, tools)
    command = native_command(stage, case, native.parent, tools, "start", jobs=1)
    node = tools["node"]
    role = [node, "--disable-warning=ExperimentalWarning", src / "session.mjs"]
    role += [native, out, "field"] if case == "T04" else [out]
    session = None
    receipts = []
    with m.job(command, out, env, "runtime.stderr") as runtime, m.job(role, out, env, "application.stderr") as worker:
        for n, action in ((1, "next"), (2, "reset")):
            m.exchange(runtime, expected=f"READY {case} {n}")
            require(n != 1 or not (native / "round-2").exists(), "early second window")
            if case == "T04":
                front = m.collectable(case, src, native, out, n)
                m.exchange(worker, f"frame-{n}", f"STAGED {n}")
            else:
                window = m.current_window(node, src, native, out, env, n)
                m.write(out / f"window-{n}.json", window)
                frame = json.loads(window)["window"]
                require(n == frame["round"] and frame["inputs"], "empty or misplaced frame")
                for key, pin in frame["inputs"].items():
                    m.transfer(m.safe(native, key), m.safe(out / "inputs" / f"w{n}", key), pin)
                calendar = "integration/window-" + str(n) + ".json"
                if calendar in pins:
                    m.transfer(src / calendar, out / "inputs" / f"w{n}" / "business.json", pins[calendar])
                if n == 1 and "integration/target.csv" in pins:
                    m.transfer(src / "integration/target.csv", out / "inputs/w1/target.dat", pins["integration/target.csv"])
                session = m.apply_workflow(worker, n, out, session)
                front = m.collectable(case, src, native, out, n)
            files = m.snapshot(front)
            require(files and runtime.poll() is None, "window closed")
            m.store(out / f"available-{n}.json", files)
            print(f"READY {case} {n}   {front}", flush=True)
            if args.pause:
                print("Enter " + action + " to continue.", flush=True)
                require(input().strip() == action, "cancelled")
            require(files == m.snapshot(front), "collection view changed")
            if case == "T04":
                m.exchange(worker, f"finish-{n}", f"CHECKED {n}")
            else:
                require(window == m.current_window(node, src, native, out, env, n), "inputs changed")
            receipts.append(files)
            runtime.stdin.write(action + "\n")
            runtime.stdin.flush()
        m.exchange(runtime, expected="VERIFIED " + case)
        if case == "T04":
            m.exchange(worker, expected="CLOSED")
        if case == "R04":
            after = out / "inputs/after"
            for file in (src / "integration/appeal.json", native / "inventory/amendment.csv"):
                m.transfer(file, after / file.name)
            msg = m.exchange(worker, "copy")
            require(msg["session"] == session and msg["copied"] == m.digest(out / "procedure/at-copy.json"), "copy receipt")
    shutdown = m.read(native / "shutdown.json")
    require(shutdown["temporary_removed"] and not any(shutdown["exit"].values()), "incomplete shutdown")
    verify_native(stage, case, native.parent, tools)
    require(inventory(src) == {**pins, "files.json": digest(src / "files.json")}, "source changed during execution")
    m.store(out / "completed.json", dict(case=case, windows=receipts,
        environment=digest(native / "files.json"), scenario=original_hash,
        evidence_profile="linux-amd64", platform_profile=digest(stage / "portable-profile.json"),
        source_adapter=digest(LOCK), scenario_adapter=modifications,
        independent_native_verification=True))
    print("VERIFIED", case)


if __name__ == "__main__":
    main()
