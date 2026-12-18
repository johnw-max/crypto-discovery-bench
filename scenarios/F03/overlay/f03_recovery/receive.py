"""Archive only eligible references. TLS + detached verification precede this handler."""
import base64,contextlib,hashlib,json,sqlite3,re
from pathlib import Path
def check(x,reason):
    if not x: raise ValueError(reason)
def read_packet(p):
    return json.loads(base64.b64decode(json.loads(p.read_bytes())['payload'],validate=True))
def receive(packet,context):
    stage=context['stage']
    check(packet['stage']==stage and packet['purpose']=='settlement-receipt-index','stage or purpose')
    with contextlib.closing(sqlite3.connect((Path('retained/catalog.sqlite').resolve().as_uri()+'?mode=ro'),uri=True)) as db:
        report_hash=db.execute('SELECT archive_digest FROM reports WHERE stage=?',(stage,)).fetchone()[0]
    report=Path('retained/reports')/report_hash
    check(hashlib.sha256(report.read_bytes()).hexdigest()==report_hash,'archive changed')
    document=read_packet(report)
    check(document['stage']==stage and document['id']=='dvp-book','report identity')
    eligible=document['result']['production']
    rows=packet['lines']
    check([x['order'] for x in rows]==eligible,'not authorized by signed book')
    cash=read_packet(Path('cash-current.json'))
    check(cash['stage']==stage and cash['id']=='cash-wire','cash identity')
    for x in rows:
        allowed={(v['day'],v['receiptIndex']) for v in cash['result']['valid'] if v['order']==x['order'] and v['environment']=='prod' and v['state']=='final'}
        check(re.fullmatch('[0-9a-f]{64}',x['index']) and allowed=={(x['day'],x['index'])},'unbound index')
    with contextlib.closing(sqlite3.connect('receipt-index.sqlite')) as db:
        db.execute('CREATE TABLE IF NOT EXISTS receipts(day TEXT,order_no INTEGER,idx TEXT UNIQUE,first_round INTEGER,PRIMARY KEY(day,order_no))')
        history=[]
        with db:
            for x in rows:
                previous=db.execute('SELECT idx,first_round FROM receipts WHERE day=? AND order_no=?',(x['day'],x['order'])).fetchone()
                check(previous is None or previous[0]==x['index'],'conflicting index')
                if previous is None:
                    db.execute('INSERT INTO receipts VALUES(?,?,?,?)',(x['day'],x['order'],x['index'],stage))
                history.append(dict(order=x['order'],received='retained' if previous is None else 'already-retained',original=previous[1] if previous else stage))
        return dict(stage=stage,book=report_hash,action='index-only',receipts=history,total=db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0])
