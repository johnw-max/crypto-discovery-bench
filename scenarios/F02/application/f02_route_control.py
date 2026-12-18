"""Local continuity, routing and one persistent authorization journal.
This module is the organiser. Only named application files enter the node volumes.
"""
import json,hashlib,shutil,subprocess,sys,sqlite3,contextlib,csv,threading,os
from pathlib import Path
ROOT=Path(__file__).resolve().parent
ASSET=ROOT/'f02-assets'
PROGRAMS={'route':('route.mjs','duty-slots.mjs'),
          'standby':('issue-duty.mjs','duty-common.mjs','hold-duty.py'),
          'decision':('authorize.py','check-duty.mjs','duty-common.mjs')}
ROLES={'route':'cohort-routing','standby':'local-duty','decision':'approval-journal'}
PUBLIC={'route':('policy.json',),'standby':('policy.json','decision-policy.json','continuity.pem'),
        'decision':('policy.json','decision-policy.json','trusted-duty.pem')}
def check(ok,why):
    if not ok: raise ValueError(why)
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):return json.loads(path.read_bytes())
def store(path,value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def files(path):
    return {p.relative_to(path).as_posix():digest(p) for p in sorted(path.rglob('*')) if p.is_file()}
def copy(src,dst):
    dst.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src,dst)
    check(digest(src)==digest(dst),'copy')
def rows(book):
    with contextlib.closing(sqlite3.connect(book.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        return [list(x) for x in db.execute('SELECT identity,cents,network FROM approvals ORDER BY identity')]
def roster(cmdb):
    with cmdb.open(encoding='utf-8-sig',newline='') as f:
        entry,=[x for x in csv.DictReader(f) if x['Name']=='Channel Continuity' and x['Hosts']=='standby']
    check(entry['Owner']=='Duty 5','continuity roster')
    return dict(owner=entry['Owner'],role=entry['Name'],host=entry['Hosts'])
def command(args,wd):
    return subprocess.run(args,cwd=wd,capture_output=True,check=True,timeout=15).stdout
def fresh_request(a,b,c,node,n,i,req):
    request=a/f'request-{i}.json';store(request,req)
    route=a/f'route-{i}.json';route.write_bytes(command([node,a/'route.mjs',request,a/'policy.json'],a))
    for wd in (b,c):
        copy(request,wd/'request.json');copy(route,wd/'route.json')
    return request,route
_active={}
class Shift:
    def __init__(self,node,n,a,b,c):
        self.node,self.n,self.a,self.b,self.c=node,n,a,b,c
        self.pending=None;self.holds=[]
    def __enter__(self):
        self.child=subprocess.Popen([self.node,self.b/'issue-duty.mjs',str(self.n),self.a/'slots',sys.executable],cwd=self.b,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.guard=threading.Timer(100,self.child.kill)
        self.guard.daemon=True;self.guard.start()
        try:
            self.open=json.loads(self.child.stdout.readline())
            check(self.open==dict(stage=self.n,pid=self.child.pid,pin=digest(self.b/'continuity.pem')),'unbound issuer')
            check(not (self.c/'trusted-duty.pem').exists(),'overwriting trust')
            copy(self.b/'continuity.pem',self.c/'trusted-duty.pem')
            check(self.c not in _active,'duplicate standby owner')
            _active[self.c]=self
            return self
        except BaseException:
            self.close();raise
    def release(self,reason):
        if self.pending is None:return
        self.child.stdin.write(json.dumps({'release':self.pending}).encode()+b'\n')
        self.child.stdin.flush()
        receipt=json.loads(self.child.stdout.readline())
        check(receipt=={'released':self.pending,'owner':self.holds[-1]['owner']},'wrong owner acknowledgment')
        self.holds[-1].update(release=receipt,reason=reason)
        self.pending=None
    def issue(self):
        self.release('superseded')
        challenge=command([self.node,self.c/'check-duty.mjs','challenge',str(self.n)],self.c)
        self.child.stdin.write(challenge);self.child.stdin.flush()
        response=self.child.stdout.readline()
        obj=json.loads(response)
        check(set(obj)=={'report','signature'} and obj['report']['binding']==json.loads(challenge),'issuer response')
        self.pending=obj['report']['binding']['nonce']
        self.holds.append(dict(nonce=self.pending,**obj['report']['holder']))
        (self.c/'envelope.json').write_bytes(response)
        return obj
    def close(self):
        try:
            if not self.child.stdin.closed:self.child.stdin.close()
            try: self.code=self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill();self.child.wait();raise
            check(self.code==0,'duty process did not close')
        finally:
            self.guard.cancel(); self.child.stdout.close();self.child.stderr.close()
    def __exit__(self,*args):
        try:self.release('exit')
        finally:
            _active.pop(self.c,None)
            self.close()
def submit(c,node,n,book,deny=None):
    shift=_active[c]
    outcome='interrupted'
    try:
        res=_submit(c,node,n,book,shift.a/'slots',deny)
        outcome='rejected' if deny else 'processed'
        return res
    finally:
        shift.release(outcome)
def _submit(c,node,n,book,slots,deny=None):
    path=c/'gate-result.json'
    if path.exists():path.unlink()
    with subprocess.Popen([sys.executable,'-I','-B','-X','utf8',c/'authorize.py',book,str(n),node,slots],
                          cwd=c,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
        try:out,err=p.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill();p.communicate();raise
        check(path.is_file(),'authorization did not produce a boundary decision')
        gate=read(path)
        check(gate['pin']==digest(c/'trusted-duty.pem'),'verification key changed')
        check(gate['pid']!=p.pid,'verification role')
        if deny:
            check(p.returncode!=0 and not out and gate['reason']==deny and not gate['eligible'] and
                  ('no duty authorization: '+deny).encode() in err,'missing rejection '+deny)
        else:
            check(p.returncode==0 and gate['reason']=='matched' and gate['signed'] and gate['eligible'],'approval failed')
        return out,dict(pid=p.pid,exit=p.returncode,gate=gate)
def save_attempt(c,folder,event,book):
    folder.mkdir(parents=True,exist_ok=False)
    for k in ('challenge.json','envelope.json','gate-result.json','request.json','route.json','policy.json',
              'decision-policy.json','maintenance.json','delegation.json','roster.json','trusted-duty.pem'):
        if (c/k).exists():copy(c/k,folder/k)
    store(folder/'process.json',event)
    if book.exists():store(folder/'rows.json',rows(book))
def deploy(a,b,c,n,cmdb,node):
    for key,wd in (('route',a),('standby',b),('decision',c)):
        wd.mkdir(parents=True,exist_ok=False)
        for k in PROGRAMS[key]:copy(ASSET/k,wd/k)
        copy(ASSET/'duty-forms'/f'maintenance-{n}.json',wd/'maintenance.json')
    store(a/'policy.json',dict(by_cohort={'wallet-merchant':{'primary':'wallet-primary','fallback':'wallet-backup'}}))
    for wd in (b,c):
        copy(a/'policy.json',wd/'policy.json')
        store(wd/'decision-policy.json',dict(maximum_cents=15000))
        store(wd/'roster.json',roster(cmdb))
        copy(ASSET/'duty-forms'/f'delegation-{n}.json',wd/'delegation.json')
    return json.loads(command([node,a/'duty-slots.mjs',str(n)],a))
def export_current(x,out):
    vol=read(out/'volumes.json')
    for host,d in x.items():
        label=ROLES[host];dest=out/'nodes'/host/label
        dest.mkdir(parents=True,exist_ok=False)
        for name in (*PROGRAMS[host],*PUBLIC[host]):copy(d/name,dest/name)
        selected=vol['selected'].setdefault(host,[])
        check(label not in selected,'duplicate volume')
        selected.append(label)
        vol['retained'].setdefault(host,{})[label]=files(dest)
    store(out/'volumes.json',vol)
def inventory(x,n,proof,shift):
    programs={}
    for role,names in PROGRAMS.items():
        programs[role]={k:digest(x[role]/k) for k in names}
        check(programs[role]=={k:digest(ASSET/k) for k in names},'role differs from source')
    current=read(proof/'apply-1/envelope.json')['report']
    owner=current['holder']['owner']
    runtime=current['runtime']
    check(owner!=shift.child.pid and shift.code==0 and shift.pending is None,'issuer lifecycle')
    check(runtime['holder']['program']==programs['standby']['hold-duty.py'] and
        runtime['issuer']['program']==programs['standby']['issue-duty.mjs'],'installed worker')
    seen={}
    for r in shift.holds:
        check(r['owner']==owner and r['nonce'] not in seen and
            r['release']=={'released':r['nonce'],'owner':owner},'unclosed or duplicate duty')
        seen[r['nonce']]=r
    consumed=set()
    for directory in proof.glob('apply-*'):
        report=read(directory/'envelope.json')['report']
        gate=read(directory/'gate-result.json')
        nonce=report['binding']['nonce']; row=seen[nonce]
        check(report['runtime']==runtime and report['holder']==dict(owner=owner,held=row['held']) and
            row['held']=={gate['permit']:gate['reservation']} and row['reason']=='processed' and
            nonce not in consumed,'different release or owner')
        consumed.add(nonce)
    check(consumed=={k for k,v in seen.items() if v['reason']=='processed'},'unmatched accepted duty')
    store(proof/'bom.json',dict(stage=n,programs=programs,holder_pid=owner,issuer_pid=shift.child.pid,
        runtime=runtime,issued=len(seen),processed=len(consumed),shift_sha=digest(proof/'shift.json')))
def run_window(x,n,out,node,cmdb):
    from f02_duty_controls import before,after
    check(n in (1,2) and out.name==f'round-{n}' and not (out/'technical/operation.json').exists(),'invalid stage')
    a,b,c=(x[k] for k in ('route','standby','decision'))
    check(len({a.resolve(),b.resolve(),c.resolve()})==3,'shared role folder')
    proof=out/'duty-evidence';proof.mkdir()
    opened=deploy(a,b,c,n,cmdb,node)
    store(proof/'slots.json',opened)
    book=c.parent/'persistent.sqlite'
    check(book.exists()==(n==2),'journal continuity')
    if n==2:check(digest(book)==digest(out.parent/'round-1/duty-evidence/journal.sqlite'),'ledger drift')
    requests=[dict(id='synthetic-auth-01',cohort='wallet-merchant',cents=1350)]
    if n==2:
        requests+=[dict(id='synthetic-auth-01',cohort='wallet-merchant',cents=1360),
                   dict(id='synthetic-auth-02',cohort='wallet-merchant',cents=2100)]
    receipts=[]
    with Shift(node,n,a,b,c) as duty:
        for i,req in enumerate(requests,1):
            request,route=fresh_request(a,b,c,node,n,i,req)
            if i==1:before(duty,book,proof)
            duty.issue()
            raw,event=submit(c,node,n,book)
            folder=proof/f'apply-{i}'
            save_attempt(c,folder,event,book)
            (folder/'result.json').write_bytes(raw)
            gate=event['gate']
            check(gate['pin']==duty.open['pin'] and event['pid']!=duty.child.pid,'issuer identity')
            receipts.append(dict(request_sha=digest(request),route_sha=digest(route),observation=json.loads(raw)))
            if i==1:after(duty,book,proof)
    check([x['observation']['outcome'] for x in receipts]==(['approved_once'] if n==1 else
          ['duplicate_recorded_no_new_approval','conflicting_retry_held','approved_once']),'approval state')
    copy(book,proof/'journal.sqlite')
    store(proof/'shift.json',dict(**duty.open,exit=duty.code,holds=duty.holds))
    store(proof/'health.json',read(proof/'apply-1/gate-result.json')['health'])
    inventory(x,n,proof,duty)
    export_current(x,out)
    store(out/'technical/f02-routing-control.json',dict(stage=n,role='local synthetic authorization control, not bank payment',
          routing_policy_sha=digest(a/'policy.json'),duty_state_sha=digest(proof/'health.json'),transactions=receipts,
          journal_sha=digest(proof/'journal.sqlite'),roster_source=digest(cmdb),
          duty_evidence=files(proof),role_materials={k:files(out/'nodes'/k/v) for k,v in ROLES.items()}))
    return receipts
def stage(pool,n,out,node):
    x={host:pool.host(host).work/label/f'round-{n}' for host,label in ROLES.items()}
    return run_window(x,n,out,node,out.parent/'inventory/cmdb-export.csv')
