import base64,hashlib,json
from f03_roles.carrier import ROLES,check
enc=lambda b:base64.b64encode(b).decode()
dec=lambda s:base64.b64decode(s,validate=True)
digest=lambda b:hashlib.sha256(b).hexdigest()
def exercise(roles, reference, frame):
    n = reference["stage"]
    local = reference["original"]
    receiver, approver, recovery = (roles[k] for k in ROLES)
    from_remote = {"stage":n,"pull":True,**{k:frame[k] for k in ("operator","report","mandate")}}
    mail={"stage":n, "mail":frame["mail"], "custody":frame["custody"],"issued":frame["issued"]}
    published = receiver.call(mail)
    check(set(published)=={"stage","published"} and published["stage"]==n,"unexpected publication acknowledgement")
    permit = approver.call(from_remote)
    shipment = permit.pop("actual")
    exchange = shipment["record"]
    check(shipment["wire"]["digest"]==published["published"],"incorrect publication")
    events=receiver.call({"readback":True})
    check(events["current"]==n and events["events"][-1]==shipment["wire"],"dual readback")
    link=dict(published=published,server=events,consumed=shipment)
    check(exchange["desk"]["transfer"]==digest(dec(frame["issued"])),"not current desk output")
    check(exchange["custody"]==digest(dec(frame["custody"])), "wrong custody input")
    check(exchange["stage"]==n and exchange["document"]==reference["document"], "cash provenance")
    check(digest(dec(exchange["result"]))==exchange["receipt"]==local["exchangeDigest"], "exchange differed")
    check(permit["ledger"] == reference["approved"],"approved rows differ")
    for key in ("authenticated","stage","digest","productionCount","exerciseCount","mandateDigest","exchangeDigest"):
        check(permit["decision"][key]==local[key], "decision differs "+key)
    check(permit["decision"]["exchangeSignatureSha"] == digest(dec(exchange["signature"])), "signature link")
    check(permit["decision"]["grantDigest"] == digest(dec(permit["grant"])), "permit link")
    check(json.loads(dec(permit["grant"]))["payload"] == reference["permit_payload"], "new permit scope")
    report = {"report":frame["report"], "grant":permit["grant"]}
    restored = recovery.call(report)
    second = recovery.call(report)
    for result, state in ((restored,"restored"), (second,"unchanged")):
        decision = result["decision"]
        check(decision["stage"]==n and decision["status"]==state and decision["destination"]=="rehearsal-only", "scope")
        check(decision["digest"]==local["digest"] and decision["exercise_excluded"]==local["exerciseCount"], "order class")
        check(result["production"]==reference["orders"] and result["ledger"]==reference["rehearsal"], "rehearsal mismatch")
    check(second["after"]==second["before"]==restored["after"], "duplicate ledger write")
    return {"stage":n,"link":link, "exchange":exchange, "reconciliation":permit, "rehearsal":restored,
            "duplicate":second}
