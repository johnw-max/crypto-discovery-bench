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
