"""Local business mechanics. No external products, sockets, real accounts or payments."""
import csv
import hashlib
import json
import datetime
from pathlib import Path


def read(path):
    return json.loads(path.read_bytes())


def save(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf8", newline="\n") as handle:
        json.dump(record, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def csv_rows(path):
    with path.open(encoding="utf8", newline="") as f:
        return list(csv.DictReader(f))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check(value, name):
    if not value:
        raise ValueError(name)


def key(row, fields):
    return tuple(row[f] for f in fields.split())


def safe(x):
    check(x.isascii() and x.replace("-", "").isalnum() and len(x) <= 32, "unsafe label")
    return x



def documents(folder, out, registry):
    grants = {r["tenant"]: r for r in csv_rows(folder / "grants.csv")}
    objects = read(folder / "objects.json")
    directory = out / "objects"
    pending, opened, committed, restored, history, trace = {}, set(), {}, [], [], []
    for r in objects["current"]:
        item = key(r, "tenant object")
        location = directory / ("-".join(map(safe, item)) + "-" + safe(r["version"]) + ".json")
        save(location, r)
        history.append((location, digest(location.read_bytes())))
        committed[item] = location
    for r in objects["isolated"]:
        save(directory / ("archive-" + safe(r["tenant"]) + "-" + safe(r["year"]) + ".json"), r)
    for event in csv_rows(folder / "events.csv"):
        tenant, obj, op, when = key(event, "tenant object operation time")
        item = (tenant, obj)
        g = grants[tenant]
        ok = (event["scope"] == g["scope"] and event["label"] == g["target"]
              and (not g["start"] or g["start"] <= when <= g["end"]))
        version = event["version"]
        status = "blocked"
        if op == "preview" and ok and g["allowed"] == "preview":
            status = "preview"
        elif op == "index":
            status = "index_only"
        elif op in ("open", "verify") and event["scope"] == "recovery":
            path = directory / ("archive-" + safe(tenant) + "-" + safe(obj) + ".json")
            if path.is_file() and read(path)["label"] == event["label"]:
                if op == "open":
                    opened.add((item, digest(path.read_bytes())))
                    status = "opened"
                elif (item, digest(path.read_bytes())) in opened:
                    restored.append([tenant, obj])
                    status = "sample_verified"
        elif ok and g["allowed"] in ("commit", "rehearse"):
            if op == "stage":
                staged = directory / ("staged-" + safe(tenant) + "-" + safe(obj) + ".json")
                prev = read(committed[item]) if item in committed else {"body": "lab"}
                record = dict(tenant=tenant, object=obj, version=version, label=event["label"], body=prev["body"])
                save(staged, record)
                pending[item] = [staged, record, "staged"]
                status = "staged"
            elif item in pending:
                staged, original, state = pending[item]
                if read(staged) == original and original["version"] == version:
                    if op == "readback" and state == "staged":
                        status = "read_back"
                    if op == "accept" and state == "read_back":
                        status = "accepted"
                    if op == "commit" and state == "accepted" and g["allowed"] == "commit":
                        committed[item] = staged
                        status = "published"
                    pending[item][2] = status
        trace.append([when, tenant, op, status])
    save(out / "operations.json", trace)
    save(out / "heads.json", [{"tenant":t,"object":o,"file":v.name} for (t,o),v in committed.items()])
