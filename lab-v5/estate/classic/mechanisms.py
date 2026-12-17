"""Isolated synthetic reporting files and media. No external devices or services."""
from pathlib import Path
import configparser
import csv
import json
import sqlite3
import struct
import tomllib
import zipfile

from operations import check, csv_rows, digest, read, safe, save


def volume_key(row):
    revision = row["revision"]
    check(type(revision) is int and revision > 0, "positive integer revision required")
    return (row["volume"], row["copy"], revision)


def members(info):
    names = info["members"]
    check(isinstance(names, list) and names and len(set(names)) == len(names) and
          all(isinstance(n, str) and n.strip() for n in names), "invalid manifest")
    return names


def volumes(folder, out, registry):
    policy = tomllib.loads((folder / "policy.toml").read_text("utf8"))
    stage, index = policy["review"], policy["index"]
    volumes = {label: read(folder / (safe(label) + ".json")) for label in (index["retain"], index["add"])}
    wanted = volumes[stage["volume"]]
    check(volume_key(wanted) == volume_key(stage), "unauthorized medium")
    dest = out / "media"
    dest.mkdir()
    events = csv_rows(folder / "reads.csv")
    media = {}
    for label, source in volumes.items():
        volume_key(source)
        for name in members(source):
            seed = "|".join([label, source["copy"], str(source["revision"]), safe(name)])
            # Synthetic nonclinical opaque data. No identity, health or customer records.
            media[(volume_key(source), name)] = b"VOL1" + struct.pack(">I", source["revision"]) + bytes.fromhex(digest(seed.encode()))
    for row in events:
        check(row["revision"].isascii() and row["revision"].isdecimal(), "non-integer revision")
        row["revision"] = int(row["revision"])
        row["digest_ok"] = row["digest_ok"] == "true"
        if row["operation"] == "read":
            key = (volume_key(row), safe(row["part"]))
            if key not in media:
                media[key] = b"VOL1" + struct.pack(">I", row["revision"]) + bytes.fromhex(digest(str(key).encode()))
    immutable = {}
    for key in sorted({k[0] for k in media}):
        label, copy, rev = key
        path = dest / f"{safe(label)}-{safe(copy)}-{rev}.zip"
        with zipfile.ZipFile(path, "x") as z:
            for (k, part), payload in sorted(media.items()):
                if k == key:
                    z.writestr(zipfile.ZipInfo(safe(part) + ".bin", (2026, 12, 16, 0, 0, 0)), payload)
        immutable[path.name] = digest(path.read_bytes())
        with zipfile.ZipFile(path) as z:
            check(z.testzip() is None, "corrupt medium")
            for row in events:
                if volume_key(row) == key and row["operation"] in {"read", "seal"}:
                    payload = z.read(row["part"] + ".bin")
                    row["observed_sha256"] = digest(payload)
                    row["digest_ok"] &= payload == media[(key, row["part"])]
        if key == volume_key(volumes[label]):
            save(out / "manifests" / (label + ".json"), dict(volumes[label],
                 sha256={p: digest(media[(key, p)]) for p in members(volumes[label])}))
    save(out / "media-readback.json", events)

def messages(mechanism,out):
    if mechanism=="handoff":return [("JV6",(out/"journal/D17.json").read_bytes())]
    return [(p.stem,p.read_bytes()) for p in sorted((out / "manifests").glob("*.json"))]
