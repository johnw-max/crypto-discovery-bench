"""Offline synthetic P04 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
batch=[]
win,lot,revision,start,end=data["window"]
for domain,w,t,r,n,at,receipt,content,stamp in data["deliveries"]:
    body=[w,t,int(r),int(n),"2026-12-14 "+at+" UTC"]
    key=[domain,receipt,content]
    allowed=domain=="desk" and body[:3]==[win,lot,revision] and start<=at<end and stamp
    sealed=key in data["seals"]
    entry=[body,key]
    added=bool(allowed and sealed and entry not in batch)
    if added:
        batch.append(entry)
    events.append([body,key,sealed,body in data["attested"],added])
write("intake.json",batch)
write("events.json",events)
