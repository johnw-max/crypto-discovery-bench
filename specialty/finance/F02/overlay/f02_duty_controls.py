"""Organiser-only controls on the same local slot, authorizer and ledger."""
from contextlib import contextmanager
from f02_route_control import read,store,check,submit,save_attempt,digest
def reject(duty,book,proof,tag,reason,signed=True,stage=None):
    sha=lambda:digest(book) if book.exists() else None
    prior=sha()
    out,event=submit(duty.c,duty.node,stage or duty.n,book,deny=reason)
    current=sha()
    check(not out and prior==current and event['gate']['signed']==signed,'invalid negative result '+tag)
    event.update(book_before=prior,book_after=current,stage=stage or duty.n)
    save_attempt(duty.c,proof/'controls'/tag,event,book)
@contextmanager
def replaced(files,change):
    originals={p:p.read_bytes() for p in files}
    try:
        for path in files:
            value=change(read(path))
            if value is None:path.unlink()
            else:store(path,value)
        yield
    finally:
        for path,data in originals.items():path.write_bytes(data)
def before(duty,book,proof):
    a,b,c=duty.a,duty.b,duty.c
    authorizations=[b/'delegation.json',c/'delegation.json']
    # Diagnostic reports are deliberately signed, even when no permission exists.
    for tag,change in [('absent-delegation',lambda x:None),('different-duty',lambda x:{**x,'owner':'unassigned'}),
                       ('expired-delegation',lambda x:{**x,'stage':x['stage']-1})]:
        with replaced(authorizations,change):
            env=duty.issue()
            check(env['report']['permit'] is None,'expected a nonauthorizing report')
            reject(duty,book,proof,tag,'not-delegated-or-not-ready')
    network=read(c/'route.json')['primary' if duty.n==1 else 'fallback']
    slot=a/'slots'/network
    held=a/'slots'/(network+'.held')
    slot.rename(held)
    try:
        env=duty.issue()
        check(env['report']['health'][network]=='unknown','missing slot incorrectly considered ready')
        reject(duty,book,proof,'missing-health','not-delegated-or-not-ready')
    finally:held.rename(slot)
    if duty.n==2:
        lock=a/'slots'/read(c/'route.json')['primary']/'reservation'
        with replaced([lock],lambda x:{**x,'ticket':x['ticket']+'-old'}):
            env=duty.issue()
            check(env['report']['health'][read(c/'route.json')['primary']]=='unknown','unexpected occupant')
            reject(duty,book,proof,'wrong-maintenance-owner','not-delegated-or-not-ready')
        with replaced(authorizations,lambda x:{**x,'ticket':x['ticket']+'-other'}):
            duty.issue()
            reject(duty,book,proof,'different-maintenance-ticket','not-delegated-or-not-ready')
    # Reuse the current signed object without allowing any write.
    duty.issue()
    with replaced([c/'request.json'],lambda x:{**x,'cents':x['cents']+1}):
        reject(duty,book,proof,'changed-request','local-context')
    with replaced([c/'decision-policy.json'],lambda x:{'maximum_cents':x['maximum_cents']+1}):
        reject(duty,book,proof,'changed-limit','local-context')
    with replaced([c/'policy.json'],lambda x:{**x,'revision':'later'}):
        reject(duty,book,proof,'changed-policy','local-context')
    reject(duty,book,proof,'different-stage','local-context',stage=3-duty.n)
    with replaced([c/'envelope.json'],lambda x:{**x,'report':{**x['report'],'permit':'changed'}}):
        reject(duty,book,proof,'changed-signed-body','signature',signed=False)
    previous=(c/'envelope.json').read_bytes()
    duty.issue()
    (c/'envelope.json').write_bytes(previous)
    reject(duty,book,proof,'earlier-challenge','wrong-binding')
    if duty.n==2:
        old=proof.parent.parent/'round-1/duty-evidence/apply-1'
        check(digest(old/'trusted-duty.pem')!=digest(c/'trusted-duty.pem'),'trust not renewed')
        (c/'envelope.json').write_bytes((old/'envelope.json').read_bytes())
        reject(duty,book,proof,'prior-signed-shift','signature',signed=False)
def after(duty,book,proof):
    reject(duty,book,proof,'already-spent','spent')
