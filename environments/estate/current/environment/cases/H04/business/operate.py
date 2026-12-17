"""Offline synthetic H04 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
last={}
held={}
notices=[]
for time,zone,num,rev,action,seq,verified in data["journal"]:
    group=(zone,num,rev)
    body=[zone,num,rev,action]
    old=last.get(group)
    if verified and action=="notify":
        notices.append([time,body])
    elif verified and action in ("accept","withdraw"):
        if group in held:
            held[group].append([time,seq,action])
        elif old is None or seq>old[0]:
            last[group]=[seq,action]
        elif seq==old[0] and action!=old[1]:
            held[group]=[[time,seq,old[1],action]]
            last[group]=[seq,"conflict"]
    events.append([time,body,seq,last.get(group)])
write("notices.json",notices)
write("conflicts.json",[[*key,rows] for key,rows in held.items()])
write("regional-register.json",[[*key,*v] for key,v in last.items()])
write("events.json",events)
