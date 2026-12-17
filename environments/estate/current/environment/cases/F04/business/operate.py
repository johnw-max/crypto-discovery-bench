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


for at, ref, caller, identity in data["requests"]:
    record("request", at=at, ref=ref, caller=caller, identity=identity)
    for ticket, origin, signer, mechanism in data["platform"]:
        if (ref, caller, identity) == (ticket, origin, signer):
            record("signature_log", at=at, ref=ticket, caller=origin, identity=signer, mechanism=mechanism)
for at, identity in data["archive"]:
    record("archive_read", at=at, identity=identity)

(out/"events.json").write_text(json.dumps(events, indent=2, ensure_ascii=False)+"\n", encoding="utf8")
with (out/"signing.csv").open("w", newline="", encoding="utf8") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for event in events for k in event)))
    writer.writeheader()
    for event in events:
        writer.writerow({k:json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list,tuple)) else v
                         for k,v in event.items()})
