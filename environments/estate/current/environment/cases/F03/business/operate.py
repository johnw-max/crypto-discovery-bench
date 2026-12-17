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


# The authenticated ledgers carry matching fields unless explicitly amended.
for order, units, amount, account, env, at in data["orders"]:
    terms = dict(day=data["day"], units=units, amount=amount, account=account,
                 environment=env, currency=data["currency"])
    record("custody", order=order, time=at, terms=terms)
    legs = []
    for number, moment, state, delta in data["cash"]:
        if number != order:
            continue
        actual = terms | delta
        record("cash", order=order, time=moment, state=state, terms=actual)
        if state == "final" and moment < data["cutoff"] and all(actual[k] == v for k,v in terms.items()):
            legs.append(moment)
    if len(legs) == 1 and at < data["cutoff"]:
        record("paired", order=order, at=max(at, legs[0]), environment=env)

(out/"events.json").write_text(json.dumps(events, indent=2, ensure_ascii=False)+"\n", encoding="utf8")
with (out/"settlement.csv").open("w", newline="", encoding="utf8") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for event in events for k in event)))
    writer.writeheader()
    for event in events:
        writer.writerow({k:json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list,tuple)) else v
                         for k,v in event.items()})
