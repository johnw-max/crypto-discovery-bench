"""Offline synthetic H01 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
seen=[]
replica=[]
for read in data["reads"]:
    at,station,channel,trusted=read[:4]
    ticket=read[4] if len(read)>4 else data["ticket"]
    roster={tuple(row[:3]):row[3] for row in data["schedule"]}
    for effective,campus,day,slot,revision in sorted(data["schedule_updates"]):
        if effective<=at:
            roster[campus,day,slot]=revision
    if channel=="checkpoint":
        replica=seen.copy()
        state="copied"
    elif channel!="live":
        state="isolated"
    elif trusted is not True or roster.get(tuple(ticket[:3]))!=ticket[4]:
        state="review"
    elif any(item[:4]==ticket[:4] for item in seen):
        state="duplicate"
    else:
        seen.append(ticket)
        state="forward"
    events.append([at,station,state])
write("east-checkpoint.json",replica)
write("events.json",events)
