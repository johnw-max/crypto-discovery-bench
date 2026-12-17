import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

from collections import Counter, defaultdict
manifest = json.loads((root / "manifest.json").read_text())
seen = {}
tally = defaultdict(Counter)
conflicts = set()
for row in csv.DictReader((root / "units.csv").read_text().splitlines()):
    key = row["zone"], row["serial"]
    batch = row["batch"]
    if key not in seen:
        tally[batch][row["unit"]] += int(row["quantity"])
    elif seen[key] != row:
        conflicts.update([batch, seen[key]["batch"]])
    events.append(dict(row, repeat=key in seen, conflict=key in seen and seen[key] != row,
                       pieces=dict(tally[batch])))
    seen.setdefault(key,row)
with (out / "closing-review.csv").open("x", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["time","batch","count"])
    for row in csv.DictReader((root / "receipts.csv").read_text().splitlines()):
        batch = row["batch"]
        units = tally.get(batch)
        ready = (row["book"] == "desk" and batch not in conflicts
                 and units is not None and dict(units)==manifest.get(batch)
                 and sorted(row["units"].split())==sorted(units)
                 and int(row["total"])==sum(units.values()))
        events.append(dict(row, received=units, conflict=batch in conflicts, queued=ready))
        if ready:
            writer.writerow([row["time"],batch,row["total"]])
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
