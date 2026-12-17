import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

from collections import defaultdict
balances = defaultdict(lambda: defaultdict(int))
for row in csv.DictReader((root / "postings.csv").read_text().splitlines()):
    balances[row["batch"]][row["merchant"]] += int(row["amount"])

sent = set()
paused = set()
for slip in json.loads((root / "desk.json").read_text()):
    batch = slip["batch"]
    if "channel" in slip:
        events.append(dict(slip, matched_dispatch=batch in sent))
    elif "instruction" in slip:
        paused.add(batch)
        events.append(slip)
    elif slip["book"] == "lab":
        (out / "format-only.txt").write_text(batch + "|" + slip["format"])
        events.append(dict(slip, destination="format-desk"))
    else:
        amounts = balances.get(batch)
        total = sum(max(x, 0) for x in amounts.values()) if amounts else None
        heads = len(set(slip["reviewers"]))
        ready = (heads >= 2 and total is not None and total == slip.get("declared")
                 and slip["format"] == "Violet" and batch not in paused)
        events.append(dict(slip, heads=heads, payable=total, dispatched=ready))
        if ready:
            sent.add(batch)
            with (out / ("dispatch-" + str(len(sent)) + ".csv")).open("x", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["merchant", "send", "carry"])
                for merchant, amount in amounts.items():
                    writer.writerow([merchant, max(0, amount), min(0, amount)])
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
