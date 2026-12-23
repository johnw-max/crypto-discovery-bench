"""Index one synthetic collection window locally. Does not connect, collect or grade."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys

FOLDERS = {"F01": "estate", "F02": "observations", "F03": ""}
EXTRA = {"M01": "index", "M02": "scope", "M03": "scope",
         "M04": "observe", "R01": "scope", "L01": "scope"}


def need(value, message):
    if not value:
        raise ValueError(message)


def checked(path):
    for item in (path.absolute(), *path.absolute().parents):
        need(not item.drive.startswith("\\\\") and not item.is_symlink()
             and not item.is_junction(), "Use plain local paths")
    return path.resolve(strict=True)


def descend(base, name):
    parts = name.split("/")
    need(all(re.fullmatch("[A-Za-z0-9_. -]+", part) and part not in (".", "..")
             and not part.endswith((" ", ".")) for part in parts), "Unexpected scope path")
    child = checked(base.joinpath(*parts))
    need(child.is_relative_to(base), "Outside window")
    return child


def digest(p):
    with checked(p).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(p):
    return json.loads(checked(p).read_bytes())


SUFFIXES = set((".pem .mjs .crt .conf .json .pub .csv .exe .der .py .go .c .dll .mts "
                ".mod .sig .p12 .elf .sqlite .pyz .kwp .sql .available .ts .toml .rs .rb "
                ".kt .java .gz .ini").split())


def index(run, tag, n, level="technical"):
    need(sys.version_info >= (3, 12), "Use Python 3.12 or later")
    need(re.fullmatch("[FCTMHPRL]0[1-4]", tag) and n in (1, 2), "Unknown case or round")
    run = checked(run)
    home = checked(run / FOLDERS.get(tag, "native") / tag)
    rnd = checked(home / f"round-{n}")
    scope = read(rnd / "scope.json")
    profile_file = home / "capability.json"
    linux = False
    if profile_file.exists():
        capability = read(profile_file)
        native = capability["native"]
        need(native["os"] == "linux" and native["arch"] == "amd64"
             and isinstance(capability["profile_id"], str), "Unexpected platform profile")
        linux = True
    suffixes = SUFFIXES | ({".so"} if linux else set())
    need(scope["phase"] == n, "Wrong round")
    targets = []
    for row in scope["targets"]:
        need(ipaddress.ip_address(row["ip"]).is_loopback and 0 < row["port"] < 65536,
             "Expected a loopback endpoint")
        targets.append({k: row[k] for k in ("node", "ip", "port", "dns")})
    files = {}

    def add(path):
        item = checked(path)
        if item.is_dir():
            for entry in sorted(item.iterdir()):
                add(entry)
        else:
            need(item.is_file() and item.is_relative_to(run), "Outside run")
            need(item.suffix.lower() in suffixes or item.name in ("known_hosts", "signature", "verified"),
                 "Unlisted file type")
            if item.suffix.lower() == ".so":
                header = item.read_bytes()[:20]
                need(len(header) == 20 and header[:6] == bytes.fromhex("7f454c460201")
                     and header[16:20] == bytes.fromhex("03003e00"), "Expected ELF amd64 shared object")
            with item.open("rb") as stream:
                for line in stream:
                    need(not re.search(rb"^-*BEGIN [A-Z ]*PRIVATE KEY-*", line.strip()), "Key material")
            if item.name == "interviews.json":
                forms = read(item)
                need(isinstance(forms, list) and all(isinstance(x, dict) and x.get("after_collection") == n
                     for x in forms), "Questionnaire comes from a different round")
            files[item.relative_to(run).as_posix()] = digest(item)

    if tag in EXTRA or tag in FOLDERS:
        # Retained files and the other round are never selected by walking a run root.
        volumes = read(rnd / "volumes.json")
        for host, folders in volumes["selected"].items():
            for folder in folders:
                base = descend(rnd / "nodes", host + "/" + folder)
                known = volumes["retained"][host][folder]
                expected = {descend(base, name).relative_to(run).as_posix(): pin
                            for name, pin in known.items()}
                before = set(files)
                add(base)
                need({k: files[k] for k in files.keys() - before} == expected, "Node content differs")
        if (home / "repos").exists():
            catalog = read(Path(__file__).resolve().parents[1] / "manifest.json")["files"]
            prefixes = ("environments/", "scenarios/") + (("portable/overlay/",) if linux else ())
            if linux and tag in FOLDERS:
                # Only this institution's exact published platform adapter is eligible.
                prefixes += (f"specialty/finance/{tag}/overlay/",)
            sources = {(Path(row["path"]).suffix, row["sha256"]) for row in catalog
                       if row["path"].startswith(prefixes)}
            before = set(files)
            add(home / "repos")
            for name in files.keys() - before:
                entry = Path(name)
                if entry.name == "signer.pem" or entry.name.endswith("-signer.pem"):
                    need((run / entry).read_bytes().startswith(b"-----BEGIN PUBLIC KEY"), "Expected public signer")
                elif entry.name == "go.mod":
                    need((run / entry).read_text("utf8").startswith("module "), "Expected module declaration")
                else:
                    need((entry.suffix, files[name]) in sources, "Unrecognized repository source")
        if (rnd / "software").exists():
            before = set(files)
            add(rnd / "software")
            installed = {".exe", ".dll", ".elf", ".pyz"} | ({".so"} if linux else set())
            need(all(Path(p).suffix.lower() in installed
                     for p in files.keys() - before), "Unexpected installed file type")
        for name in ("hsm-keys.csv", "interviews.json"):
            if (rnd / name).exists():
                add(rnd / name)
        for name in (("cmdb-export.csv", "names.csv") if n == 1 else ("amendment.csv",)):
            if (home / "inventory" / name).exists():
                add(home / "inventory" / name)
        if tag in EXTRA:
            entry = read(run / f"{EXTRA[tag]}-{n}.json")
            path = next(entry[k] for k in ("baseScope", "base", "approvedNativeScope", "scope") if k in entry)
            need(path == f"native/{tag}/round-{n}/scope.json", "Mismatched supplement")
            for name in next(entry[k] for k in ("additionalSource", "additional", "extra") if k in entry):
                need(name.startswith(("apps/", "installed/")), "Unexpected supplement")
                add(descend(run, name))
    else:
        front = checked(run / f"front-{n}")
        data = front / "targets.json"
        visible = read(data) if data.exists() else read(front / "scope.json")["targets"]
        need(visible == targets, "Target list differs from this round")
        add(front / "collection")
        add(front / "forms")
        relative = {str(Path(k).relative_to(front.relative_to(run)).as_posix()): v
                    for k, v in files.items()}
        if data.exists():
            relative["targets.json"] = digest(data)
            if (run / f"index-{n}.json").exists():
                record = read(run / f"index-{n}.json")
                wanted = record["files" if tag == "F04" else "window"]
            elif (run / f"available-{n}.json").exists():
                wanted = read(run / f"available-{n}.json")
            else:
                wanted = read(run / "completed.json")["windows"][n-1]
        else:
            record = read(front / "scope.json")
            need(record["stage"] == n, "Wrong scope")
            wanted = {group + "/" + p: pin for group, key in (("collection","files"),("forms","forms"))
                      for p, pin in record[key].items()}
        need(relative == wanted, "Window file set or digest changed")

    need(any(k.endswith("/interviews.json") for k in files) and targets, "Incomplete window")
    # Check the complete source inventory above but never offer a whole directory to a collector.
    forms = {"interviews.json", "hsm-keys.csv", "cmdb-export.csv", "names.csv", "amendment.csv"}
    def audience(path):
        entry = Path(path)
        if entry.name.endswith("-control.kwp"):
            return "review"
        if entry.name in forms:
            return "forms"
        if entry.name in {"known_hosts", "client.json", "channels.json", "duty-config.json",
                          "endpoint.json", "signer-config.json", "package.json"}:
            return "technical"
        if entry.suffix.lower() in {".json", ".csv", ".sqlite", ".available", ".gz", ""}:
            return "review"
        return "technical"
    selected = {key: value for key, value in files.items() if audience(key) == level}
    need(selected and level in ("technical", "forms"), "Empty selection")
    scope_hash = digest(rnd / "scope.json")
    material = {k: v for k, v in files.items() if audience(k) in {"technical", "forms"}}
    binding_fields = [tag, n, scope_hash, material]
    platform_binding = {}
    if linux:
        platform_binding = {"profile_id": capability["profile_id"], "capability_sha256": digest(profile_file)}
        binding_fields.append(platform_binding)
    binding = json.dumps(binding_fields, sort_keys=True,
                         separators=(",", ":"), ensure_ascii=False).encode("utf8")
    return {"case": tag, "round": n, "level": level, "scope_sha256": scope_hash,
            "window_sha256": hashlib.sha256(binding).hexdigest(),
            "evidence": "declared inputs only", "collector_result": None,
            "targets": targets if level == "technical" else [], "available_file_sha256": selected,
            **platform_binding}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("case")
    cli.add_argument("--run", required=True, type=Path)
    cli.add_argument("--round", type=int, choices=(1, 2), required=True)
    cli.add_argument("--level", choices=("technical", "forms"), default="technical")
    action = cli.add_mutually_exclusive_group(required=True)
    action.add_argument("--out", type=Path)
    action.add_argument("--verify", type=Path, help="Recompute and compare a saved local index")
    args = cli.parse_args()
    try:
        if args.verify:
            saved = read(args.verify)
            current = index(args.run, args.case, args.round, args.level)
            need(current == saved, "Window or selection has changed")
            print("Same declared inputs and scope. No collector output was verified.")
            return
        dest = checked(args.out.parent) / args.out.name
        need(dest.suffix == ".json" and not dest.is_relative_to(checked(args.run))
             and not dest.is_relative_to(Path(__file__).resolve().parents[1]),
             "Choose a new JSON file outside the checkout and run directory")
        result = index(args.run, args.case, args.round, args.level)
        with dest.open("xb") as stream:
            stream.write((json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode("utf8"))
    except (OSError, ValueError, TypeError, KeyError, StopIteration) as error:
        cli.exit(1, f"Could not index the requested window. Check its case, round and inputs. {error}\n")
    print("Indexed declared inputs only. No collection was performed.")


if __name__ == "__main__":
    main()
