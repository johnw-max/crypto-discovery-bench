import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

from collections import defaultdict
lots = json.loads((root / "seals.json").read_text())
samples = defaultdict(lambda: defaultdict(set))
returned = set()
unverified = set()
for row in csv.DictReader((root / "arrivals.csv").read_text().splitlines()):
    lot = row["lot"]
    if row["signature"] != "valid":
        unverified.add(lot)
    if row["seq"]:
        samples[lot][int(row["seq"])].add(int(row["temp"]))
    else:
        returned.add(lot)
    if lot not in lots:
        events.append(dict(row, manifest=None))
        continue
    start,end = lots[lot]
    stream = samples[lot]
    missing = sorted(set(range(start,end+1)) - stream.keys())
    conflict = sorted(k for k,v in stream.items() if len(v)>1)
    excursion = sorted(k for k,v in stream.items() if min(v)<3 or max(v)>8)
    events.append(dict(row, missing=missing, conflict=conflict, excursion=excursion,
                       store_receipt_seen=lot in returned, distinct=len(stream),
                       all_signatures_valid=None if lot in unverified else True,
                       review_ready=None if lot in unverified else
                       (lot in returned and not missing and not conflict and not excursion
                        and set(stream)==set(range(start,end+1)))))
with (out / "sensor-rollup.csv").open("x",newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["lot","sequence","temperature","store_receipt_seen","all_signatures_valid"])
    for lot, stream in samples.items():
        for seq, temps in sorted(stream.items()):
            for temp in sorted(temps):
                writer.writerow([lot,seq,temp,lot in returned,"unknown" if lot in unverified else "valid"])
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
