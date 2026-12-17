"""Offline synthetic P02 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
register=[]
for time,*key in data["queries"]:
    state="manual"
    rows=[r for r in data["decisions"] if r[0]<=time and r[1:4]==key]
    try:
        flags={"true":True,"false":False}
        accepted=[]
        for r in rows:
            if len(r)!=9 or not isinstance(r[6],str) or not r[6].strip() or r[8] not in flags:
                raise ValueError("Incomplete decision")
            if flags[r[7]]:
                accepted.append(r)
        row=max(accepted,key=lambda r:int(r[4]))
        names={n.strip() for n in row[6].split(",") if n.strip()}
        copy=flags[row[8]]
        if row[5]=="hold":
            state="suspended"
        elif row[5]=="open" and len(names)>=2:
            state="copy" if copy else "reading-room"
    except (IndexError,KeyError,ValueError,TypeError):
        state="manual"
    events.append([time,key,state])
    reg=data["registration"]
    if state=="copy" and reg[1:4]==key and "14:10"<=reg[0]<=time<="14:45":
        register.append([time,key,reg[-1]])
write("proof-register.json",register)
write("events.json",events)
