import csv, json, sys
from pathlib import Path

root = Path(__file__).parent
out = Path(sys.argv[1])
out.mkdir()
events = []

from hashlib import sha256
case = json.loads((root / "intake.json").read_text())
attachment = {k:case[k] for k in ("case", "object", "photo")}
content = json.dumps(attachment, sort_keys=True).encode()
(out / "sealed-index.json").write_bytes(content)
digest = sha256(content).hexdigest()
events.append(dict(attachment, day=14, digest=digest))
pending = []
verified = []
for item in csv.DictReader((root / "opinions.csv").read_text().splitlines()):
    linked = all(item[k] == case[k] for k in ("case", "object"))
    if linked and item["signature"] == "received":
        pending.append(item["report"])
    elif linked and item["signature"] == "valid":
        verified.append(item["report"])
    events.append(dict(item, linked=linked, pending_verification=list(pending),
                       review_queue=list(verified)))
missing = sorted({"warehouse", "accounts"} - set(case["confirmations"]))
packet = dict(room=case["room"], id=case["appeal"], index=digest, attachments=verified)
(out / "appeal.json").write_text(json.dumps(packet))
events.append(dict(packet, day=case["day"], outstanding=missing))
(out / "events.json").write_text(json.dumps(events, indent=2), encoding="utf8")
