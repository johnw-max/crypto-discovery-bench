"""Offline document custody. Keep front sessions, bridge records and customer slips distinct."""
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


routes = {(zone, terminal): (tenant, queue) for zone, terminal, tenant, queue in data["routes"]}
for region, link, terminal, at, group in data["links"]:
    tenant, queue = routes[region, terminal]
    session = dict(region=region, link=link, terminal=terminal, tenant=tenant)
    record("session", **session, time=at, group=group)
    for zone, conn, batch, version in data["uploads"]:
        if (zone, conn) != (region, link):
            continue
        tag = dict(**session, batch=batch, queue=queue, version=version)
        record("upload", **tag)
        hops = [row for row in data["bridge_log"] if row[:4] == [region, queue, link, batch]]
        if version != data["format"]:
            record("format_return", **tag)
            outcome = "format_return"
        elif len(hops) == 1:
            outbound, selected = hops[0][4:]
            record("deposit", **tag, outbound=outbound, bridge=selected)
            outcome = "deposit"
        else:
            record("bridge_reconciliation", **tag, entries=len(hops))
            outcome = None

        slips = [s for s in data["customer_slips"]
                 if s[:5] == [region, tenant, terminal, link, batch]]
        if (len(slips) == 1 and outcome and slips[0][6] == outcome
                and slips[0][5] >= at and not (outcome == "format_return" and hops)):
            kind = "customer_receipt" if outcome == "deposit" else "customer_return_notice"
            record(kind, **tag, time=slips[0][5])
        else:
            record("unreconciled", **tag, slips=len(slips))

for time, tenant, action in data["switches"]:
    record("pool_change", time=time, tenant=tenant, action=action)
record("pool_export", **data["pool_export"])

(out/"events.json").write_text(json.dumps(events, indent=2, ensure_ascii=False)+"\n", encoding="utf8")
with (out/"delivery.csv").open("x", newline="", encoding="utf8") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for event in events for k in event)))
    writer.writeheader()
    for event in events:
        writer.writerow({k:json.dumps(v, ensure_ascii=False) if isinstance(v,(dict,list,tuple)) else v
                         for k,v in event.items()})
