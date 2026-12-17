"""Offline synthetic P03 business events. Flags represent supplied attestations."""
import json
import sys
from pathlib import Path

data=json.loads(Path(__file__).with_name("input.json").read_bytes())
out=Path(sys.argv[1])
out.mkdir(parents=True)

def write(name, rows):
    (out/name).write_text(json.dumps(rows,indent=2)+"\n",encoding="utf-8")

events=[]
by_book={}
bags=[]
for time,action,n,value in data["queue"]:
    book,ticket,seq,desk,expiry,valid=data["passes"][n-1]
    old=by_book.get(book)
    status="ignored"
    if action=="hold" and valid and value==desk and time<expiry:
        if (not old and seq==1) or (old and old[:2]==[ticket,seq-1] and old[2]):
            by_book[book]=[ticket,seq,None]
            status="reserved"
        else:
            status="blocked"
    elif action=="receipt" and old and old[:2]==[ticket,seq] and value:
        old[2]=value
        status="released"
    elif action=="ship" and old==[ticket,seq,None]:
        bags.append([book,ticket,n,value])
        status="in-transit"
    events.append([time,action,book,seq,status])
write("bags.json",bags)
write("events.json",events)
