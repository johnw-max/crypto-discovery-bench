"""Offline synthetic H03 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
start,end=data["change_window"]
# First observed roster lookup is the conservative availability bound.
available=data["snapshot_available_from"]
if not start<=available<=end:
    raise ValueError("Snapshot start outside approved change window")
receipts=[]
for time,zone,period,identifier,n,path in data["requests"]:
    key=[zone,period,identifier,n]
    count=None
    if path in ("relay","transport"):
        state="no-receipt"
    elif time<available:
        state="review"
    else:
        district,month,version,trusted=data["load"]
        allowed=(trusted is True and [zone,period]==[district,month] and identifier.strip()
                 and type(version)==int and version>0 and type(n)==int and n==version)
        if allowed:
            count=data["synthetic_rows"].count(key)
        state="listed" if count==1 else "review"
        if count==1:
            receipts.append([time,key])
    events.append([time,key,path,count,state])
write("lookup-receipts.json",receipts)
write("events.json",events)
