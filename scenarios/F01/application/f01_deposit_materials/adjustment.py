"""One local adjustment export for the delivered branch row. No posting authority."""
import json,sys
from pathlib import Path

def submit(batch,slip):
    if set(slip)!={"batch","received"} or slip["batch"]!=batch:
        raise ValueError("different-batch")
    rows=slip["received"]
    if not isinstance(rows,list) or len(rows)!=1 or not isinstance(rows[0],list) or len(rows[0])!=2:
        raise ValueError("missing-or-ambiguous-branch-row")
    source,number=rows[0]
    if source!="Branch" or type(number) is not int or number<=0:
        raise ValueError("wrong-source-or-event")
    return dict(role="branch-funding-adjustment",event=number,batch=batch,state="submitted")

if __name__=="__main__":
    try:record=submit(sys.argv[1],json.loads(Path(sys.argv[2]).read_bytes()))
    except ValueError as error:raise SystemExit(str(error))
    print(json.dumps(record))

