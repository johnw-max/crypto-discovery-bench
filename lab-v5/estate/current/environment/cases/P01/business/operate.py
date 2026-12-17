"""Offline synthetic P01 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
for time,channel,office,number,version,batch,ticket_ok,list_ok in data["checks"]:
    key=[office,number,version]
    issued=any(row[:3]==key and (row[3] is None or row[3]<=time) for row in data["issued"])
    revoked=any(row[:3]==key and row[3]<=time for row in data["revoked"])
    state="counter"
    if office==data["district"] and issued and ticket_ok is True and list_ok is True and batch>=data["minimum"]:
        state="revoked" if revoked else "valid"
    events.append([time,channel,key,batch,state])
write("counter.json",[e for e in events if e[-1]=="counter"])
write("events.json",events)
