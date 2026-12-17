import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

current, custody = {}, set()
journal = list(csv.DictReader((root / "consignment.csv").read_text().splitlines()))
with (out / "handover.csv").open("x", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["before","carrier","bill","edition","manifest","custody"])
    for cutoff in ("02:10", "03:00"):
        while journal and journal[0]["time"] < cutoff:
            row = journal.pop(0)
            key = row["carrier"], row["bill"]
            item = int(row["edition"]), row["manifest"]
            if row["lane"] == "desk":
                if row["action"] == "issue" and current.get(key,(0,))[0] < item[0]:
                    current[key] = item
                elif row["action"] == "take" and current.get(key) == item:
                    custody.add((key,item))
            events.append(dict(row, active=current.get(key),
                               held=(key,current.get(key)) in custody))
        for key, item in current.items():
            writer.writerow([cutoff, *key, *item, (key,item) in custody])
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
