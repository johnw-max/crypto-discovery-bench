"""Index operator-approved benchmark evidence bytes; never grades or authenticates them."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys

HEX = re.compile(r"[0-9a-f]{64}")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
FIXED = ("fixed-discovery", "fixed-combined")
PROFILES = FIXED + ("static-artifacts", "network-observation", "authorized-host", "specialist")
KINDS = ("source", "input", "output", "scope", "receipt", "review", "other")
META = ("collector", "collectorVersion", "model", "observedAt")
MAX_INDEX = 8 * 1024 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def fields(obj, allowed):
    need(isinstance(obj, dict) and set(obj) == set(allowed), "unexpected or missing fields")

def token(x):
    return isinstance(x, str) and TOKEN.fullmatch(x)

def digest(x):
    return isinstance(x, str) and HEX.fullmatch(x)

def text(x):
    return isinstance(x, str) and 0 < len(x.strip()) <= 512 and not any(ord(c) < 32 for c in x)

def stamp(x):
    need(text(x), "invalid observed time")
    t = dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
    need(t.utcoffset() is not None, "observed time must include timezone")

def unique(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def bytes_json(path):
    need(path.is_file() and not path.is_symlink(), "index/spec must be a regular file")
    need(path.stat().st_size <= MAX_INDEX, "index/spec too large")
    raw = path.read_bytes()
    return raw, json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def artifact_path(root, name):
    need(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", name),
         "artifact path must be a local relative POSIX path")
    parts = PurePosixPath(name).parts
    need(all(x not in (".", "..") for x in name.split("/")), "unsafe relative path")
    path = root
    for part in parts:
        path /= part
        need(not path.is_symlink() and not getattr(path, "is_junction", lambda: False)(),
             "linked artifact path not permitted")
    path = path.resolve(strict=True)
    need(path.is_relative_to(root) and path.is_file(), "artifact must be within evidence root")
    return path

def measure(path):
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
            count += len(block)
    return {"sha256": h.hexdigest(), "bytes": count}

def base(obj):
    need(token(obj["case"]) and obj["profile"] in PROFILES, "bad case or profile")
    need((obj["round"] is None if obj["profile"] in FIXED
          else type(obj["round"]) is int and obj["round"] in (1, 2)), "bad observation round")
    need(token(obj["sourceRelease"]), "invalid declared source release")
    fields(obj["metadata"], META)
    for key, value in obj["metadata"].items():
        need(value is None or text(value), "bad metadata")
        if key == "observedAt" and value is not None:
            stamp(value)
    need(isinstance(obj["artifacts"], list) and obj["artifacts"], "no artifacts")

def entries(rows, root, indexed, profile):
    result, used, kinds, paths = [], set(), set(), set()
    for item in rows:
        state = item.get("state") if isinstance(item, dict) else None
        present = state == "present"
        need(present or state == "missing", "artifact state must be present or missing")
        expected = ["id", "kind", "state"] + (["path"] if present else ["reason"])
        if indexed and present:
            expected += ["sha256", "bytes"]
        fields(item, expected)
        need(token(item["id"]) and item["id"] not in used and item["kind"] in KINDS, "bad or duplicate artifact id/kind")
        used.add(item["id"])
        kinds.add(item["kind"])
        if present:
            path = artifact_path(root, item["path"])
            need(path not in paths, "duplicate artifact path")
            paths.add(path)
            observed = measure(path)
            if indexed:
                need(digest(item["sha256"]) and type(item["bytes"]) is int and item["bytes"] >= 0 and
                     all(item[k] == v for k, v in observed.items()), "artifact byte mismatch: " + item["id"])
            result.append({**item, **observed})
        else:
            need(text(item["reason"]), "missing artifact needs a reason")
            result.append(dict(item))
    required = {"source", "input", "output"} if profile in FIXED else {"source", "scope", "output"}
    if profile in ("static-artifacts", "specialist"):
        required.add("input")
    need(required <= kinds, "declare required evidence categories (including missing)")
    return result

def completeness(obj):
    return ("incomplete" if any(x["state"] == "missing" for x in obj["artifacts"])
            or obj["profile"] == "fixed-combined" and obj["previous"]["status"] != "linked"
            else "indexed")

def source_identity(obj):
    return sorted((x["id"], x["sha256"]) for x in obj["artifacts"]
                  if x["kind"] == "source" and x["state"] == "present")

def prior_binding(path, expected_digest, current):
    need(path is not None and digest(expected_digest), "prior index and reviewer-held hash required")
    raw, prior = bytes_json(path)
    need(sha(raw) == expected_digest, "prior index differs from reviewer-held hash")
    need(prior.get("schema") == 1 and prior.get("profile") == "fixed-discovery" and
         prior.get("case") == current["case"] and prior.get("sourceRelease") == current["sourceRelease"] and
         prior.get("status") == "indexed", "prior stage identity/status differs")
    need(source_identity(prior) and source_identity(prior) == source_identity(current), "prior source evidence differs")
    return {"status": "linked", "sha256": expected_digest}

def seal(spec, root, out, prior=None, prior_sha=None, unlinked=None):
    _, obj = bytes_json(spec)
    fields(obj, ("case", "round", "profile", "sourceRelease", "metadata", "artifacts"))
    base(obj)
    obj["artifacts"] = entries(obj["artifacts"], root, False, obj["profile"])
    if obj["profile"] == "fixed-combined":
        if prior is not None or prior_sha is not None:
            need(unlinked is None, "conflicting previous-stage status")
            previous = prior_binding(prior, prior_sha, obj)
        else:
            need(text(unlinked), "explicit reason required for unlinked combined-only practice")
            previous = {"status": "unlinked", "reason": unlinked}
    else:
        need(prior is None and prior_sha is None and unlinked is None, "previous link only for fixed-combined")
        previous = {"status": "not-applicable"}
    obj.update(schema=1, previous=previous, indexedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    obj["status"] = completeness(obj)
    raw = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    with out.open("xb") as stream:
        stream.write(raw)
    return {"indexSHA256": sha(raw), "status": obj["status"], "metadataNotSupplied": [k for k in META if obj["metadata"][k] is None]}

def verify(index, root, expected, prior=None, prior_sha=None):
    need(digest(expected), "reviewer-held index SHA-256 required")
    raw, obj = bytes_json(index)
    need(sha(raw) == expected, "index differs from reviewer-held hash")
    fields(obj, ("schema", "case", "round", "profile", "sourceRelease", "metadata", "artifacts", "indexedAt", "previous", "status"))
    need(obj["schema"] == 1, "unsupported index schema")
    base(obj)
    stamp(obj["indexedAt"])
    obj["artifacts"] = entries(obj["artifacts"], root, True, obj["profile"])
    prev = obj["previous"]
    need(isinstance(prev, dict), "bad previous stage")
    if obj["profile"] == "fixed-combined":
        if prev.get("status") == "linked":
            fields(prev, ("status", "sha256"))
            need(prev == prior_binding(prior, prior_sha, obj), "previous-stage link differs")
        else:
            fields(prev, ("status", "reason"))
            need(prev["status"] == "unlinked" and text(prev["reason"]) and prior is None and prior_sha is None,
                 "invalid unlinked stage")
    else:
        need(prev == {"status": "not-applicable"} and prior is None and prior_sha is None, "unexpected previous stage")
    need(obj["status"] == completeness(obj), "inconsistent index status")
    return {"indexSHA256": expected, "status": "MATCH" if obj["status"] == "indexed" else "INCOMPLETE",
            "metadataNotSupplied": [k for k in META if obj["metadata"][k] is None],
            "limitation": "Byte identity against the supplied reviewer-held digest only; no origin, time, collection coverage, semantics or score is authenticated."}

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="command", required=True)
    for k in ("seal", "verify"):
        p = actions.add_parser(k)
        p.add_argument("--root", type=Path, required=True)
        p.add_argument("--previous-index", type=Path)
        p.add_argument("--previous-sha256")
        if k == "seal":
            p.add_argument("--spec", type=Path, required=True)
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--unlinked-combined-reason")
        else:
            p.add_argument("--index", type=Path, required=True)
            p.add_argument("--expected-sha256", required=True)
    a = cli.parse_args()
    try:
        root = a.root.resolve(strict=True)
        need(root.is_dir(), "local evidence root must be a directory")
        if a.command == "seal":
            result = seal(a.spec, root, a.out, a.previous_index, a.previous_sha256, a.unlinked_combined_reason)
        else:
            result = verify(a.index, root, a.expected_sha256, a.previous_index, a.previous_sha256)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1 if result["status"] == "INCOMPLETE" else 0
    except (ValueError, OSError, KeyError, TypeError) as e:
        print("Invalid evidence index: " + str(e), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
