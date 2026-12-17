import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

rollout = json.loads((root / "rollout.json").read_text())
local = set()
sales = {}
timeline = []
for channel in ("terminal", "merge"):
    rows = csv.DictReader((root / (channel + ".csv")).read_text().splitlines())
    timeline.extend((row["at"], channel, row) for row in rows)

first = {}
with (out / "reconciliation.csv").open("x", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["voucher", "sale", "booked", "variance"])
    for at, channel, row in sorted(timeline, key=lambda entry: entry[0]):
        if channel == "terminal":
            shop, voucher = row["shop"], row["voucher"]
            key = shop, voucher
            supported = voucher == "S18" or (voucher == "S22" and shop in rollout
                                              and row["at"][:2] >= rollout[shop])
            redeem = supported and key not in local and shop != "X"
            events.append(dict(row, supported=supported, repeated=key in local, issued=redeem))
            if redeem:
                local.add(key)
                sales[row["sale"]] = voucher
            continue
        upload = row
        sale = upload["sale"]
        if sale not in sales:
            events.append(dict(upload, receipt="unmatched"))
            continue
        voucher = sales[sale]
        previous = first.get(voucher)
        first.setdefault(voucher, sale)
        events.append(dict(upload, previous=previous, voucher=voucher))
        if sale != previous:
            writer.writerow([voucher, sale, 0 if previous else 200, 200 if previous else 0])
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
