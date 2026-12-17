import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

active, released, picks = {}, {}, {}
with (out / "locker.csv").open("x", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["order", "pick", "locker"])
    for row in csv.DictReader((root / "route.csv").read_text().splitlines()):
        order, action, ref, parent = (row[x] for x in ("order","action","ref","parent"))
        registered = False
        if action == "hold":
            registered = order not in active and released.get(order, "") == parent
            if registered:
                active[order] = ref
                released.pop(order, None)
        elif action == "cancel":
            registered = active.get(order) == parent
            if registered:
                del active[order]
                released[order] = ref
        elif action == "pick":
            # Some warehouse extracts begin at the picking desk.
            registered = not parent or active.get(order) == parent
            if registered:
                picks[order] = ref
        elif action == "locker":
            registered = picks.get(order) == parent
            if registered:
                writer.writerow([order, parent, ref])
        elif action == "compare":
            events.append(dict(row, lane="trial"))
            continue
        events.append(dict(row, recorded=registered, occupancy=active.get(order)))
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
