import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

def rows(name):
    return list(csv.DictReader((root / (name + ".csv")).read_text().splitlines()))

def key(row):
    return tuple(row[k] for k in ("day","line","train","ticket"))

routes = json.loads((root / "routes.json").read_text())
tickets = rows("tickets")
rides = rows("rides")
with (out / "desk.csv").open("x",newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["at","request","version","current","coverage","observed"])
    for mark in rows("coverage"):
        latest = {}
        for issue in tickets:
            if issue["issued"] <= mark["at"]:
                ident = key(issue)
                latest[ident] = max(latest.get(ident, 0), int(issue["edition"]))
        for row in tickets:
            if max(row["received"],row["issued"]) > mark["at"]:
                continue
            stations = routes[row["line"]]
            coverage = min(mark[s] for s in stations)
            matches = {r["id"] for r in rides if r["book"]=="desk" and
                       r["arrival"]<=mark["at"] and r["station"] in stations and
                       key(r)==key(row) and r["edition"]==row["edition"]}
            count = len(matches) if matches or coverage>=row["depart"] else None
            writer.writerow([mark["at"], row["request"], row["edition"],
                             latest[key(row)], coverage, count])
            events.append(dict(row, asof=mark["at"], coverage=coverage,
                               current=latest[key(row)], rides=sorted(matches), count=count))
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
