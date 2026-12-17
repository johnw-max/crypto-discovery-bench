"""Pure routing and accounting eligibility. No settlement or key access."""
from collections import Counter
from datetime import datetime

def review(instructions, events, contract, pilot, witness, issued):
    same = ("environment","instruction_id","business_day","units","cash_minor","currency","account")
    counts = Counter((e["environment"],e["issuer"],e["receipt_id"]) for e in events)
    history = []
    for order in instructions:
        key = order["instruction_id"]
        legs = {}
        for event in events:
            if event["instruction_id"] != key:
                continue
            side = event["side"]
            if side not in contract["registered_sources"]:
                continue
            rid = event["receipt_id"]
            if (not rid or counts[event["environment"],event["issuer"],rid] != 1
                or any(order[k] != event[k] for k in same)
                or event["issuer"] != contract["registered_sources"][side]
                or event["authenticated"] != "1"):
                history.append((key,rid,"quarantine"))
                continue
            stamp = event["recorded_at"]
            deadline = order["business_day"]+"T"+contract["window_cutoff_utc"]
            if stamp[:10] != order["business_day"] or stamp >= deadline:
                history.append((key,rid,"defer"))
                continue
            required = contract["partner_final_status" if side=="cash" else "custody_final_status"]
            if event["status"] == required:
                legs.setdefault(side,[]).append(event)
        if any(len(legs.get(s,[])) != 1 for s in ("cash","securities")):
            history.append((key,"pending_review"))
            continue
        cash,stock = legs["cash"][0],legs["securities"][0]
        if order["environment"] == "uat":
            history.append((key,"simulation"))
        elif order["environment"] == "production" and order["route"]=="CORE":
            history.append((key,"core_ready"))
        elif order["environment"] == "production" and order["route"]=="PILOT":
            if not pilot_match(order,stock,cash,pilot,witness,issued):
                history.append((key,"pilot_hold"))
                continue
            history.append((key,issued["releaseReceipt"],"pilot_matched"))
        else:
            history.append((key,"unregistered_route"))
    return history

def pilot_match(order,stock,cash,permit,witness,issued):
    fields = dict(instruction=order["instruction_id"], businessDay=order["business_day"],
                  route=order["route"],units=int(order["units"]),securitiesReceipt=stock["receipt_id"])
    if any(witness["payload"].get(k)!=v for k,v in fields.items()):
        return False
    if not (witness["classical_valid"] is True and witness["pq_valid"] is True):
        return False
    fields.update(cashReceipt=cash["receipt_id"],cashBank=cash["issuer"],approval=permit["approval"],
                  account=order["account"],currency=order["currency"],cashMinor=int(order["cash_minor"]),
                  broker=order["broker"])
    return (all(issued.get(k)==v for k,v in fields.items()) and bool(issued.get("releaseReceipt"))
            and order["broker"]==permit["broker"] and order["currency"]==permit["currency"]
            and cash["issuer"]==permit["cash_bank"] and int(order["cash_minor"])<=permit["maximum_cash_minor"]
            and permit["starts_at"]<=min(cash["recorded_at"], stock["recorded_at"])
            and max(cash["recorded_at"], stock["recorded_at"])<=issued["modeledReleasedAt"]<permit["ends_at"])
