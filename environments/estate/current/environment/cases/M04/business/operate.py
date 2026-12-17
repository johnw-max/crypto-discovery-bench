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


book = {}
for at, site, reader, ticket, amount in data["receipts"]:
    record("ticket", at=at, site=site, reader=reader, number=ticket, amount=amount)
    if site == "live":
        book.setdefault((data["slot"],ticket), amount)
volume = sum(book.values())
if volume >= data["minimum"]:
    offer = data["offer"]
    record("offer", number=offer, slot=data["slot"], tickets=[key[1] for key in book], amount=volume)
    if offer in data["confirmations"]:
        record("market_receipt", number=offer, reference=data["confirmations"][offer])

(out/"events.json").write_text(json.dumps(events, indent=2, ensure_ascii=False)+"\n", encoding="utf8")
with (out/"offer.csv").open("w", newline="", encoding="utf8") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for event in events for k in event)))
    writer.writeheader()
    for event in events:
        writer.writerow({k:json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list,tuple)) else v
                         for k,v in event.items()})
