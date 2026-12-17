"""Offline business records. Imported signatures and acknowledgements are synthetic facts."""
import csv
import json
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("operate.py OUT")
data = json.loads(Path(__file__).with_name("inputs.json").read_bytes())
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=False)
events = []


def record(kind, **fields):
    events.append(dict(kind=kind, **fields))


parts = dict(data["received"])
if set(parts) == set(data["sources"]):
    seq, ref, scheme = data["signed"]
    record("close", batch=data["batch"], inputs=parts, event=seq, receipt=ref, format=scheme)
    check, seen = data["verified"]
    if seen == ref:
        record("clearing", event=check, receipt=seen)
        for reply in data["replies"]:
            if reply == [data["batch"], data["control"]]:
                record("report", batch=reply[0], reply=reply[1])

(out/"events.json").write_text(json.dumps(events, indent=2, ensure_ascii=False)+"\n", encoding="utf8")
with (out/"closing.csv").open("w", newline="", encoding="utf8") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for event in events for k in event)))
    writer.writeheader()
    for event in events:
        writer.writerow({k:json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list,tuple)) else v
                         for k,v in event.items()})
