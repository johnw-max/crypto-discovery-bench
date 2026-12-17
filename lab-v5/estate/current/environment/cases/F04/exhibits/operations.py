"""Independent contract operations. Events and provider receipts are input rows."""
from datetime import datetime

def reconcile(event, routes, audit, grant):
    app = event["consumer"]
    ident = event["identity"]
    code = event["record_id"]
    if app == "LAB" and event["environment"] == "test":
        return "sandbox_log"
    if event["environment"] != "production":
        return "scope_review"
    if app == "ARC":
        if event["operation"] == "verify" and ident in routes["read_only"]:
            return "read_original"
        return "reject_write"
    if app == "BKP" and event["operation"] == "restore_success":
        return {"restored_object":code}
    if app not in routes["clients"]:
        return "separate_channel"
    client = routes["clients"][app]
    if event["operation"] != "sign" or client["identity"] != ident:
        return "queue_for_review"
    ts = datetime.fromisoformat(event["ts_utc"])
    if app == "POL" and not (grant["record"] == "CAB-610" and grant["decision"] == "approved"
            and grant["environment"] == event["environment"] and client["caller"] == "pol-a"
            and datetime.fromisoformat(grant["window_start_utc"]) <= ts < datetime.fromisoformat(grant["window_end_utc"])):
        return "queue_for_review"
    receipts = [r for r in audit if r["environment"] == event["environment"]
                and r["request_id"] == code and r["caller"] == client["caller"]
                and r["provider"] == routes["service"] and r["identity"] == ident
                and r["operation"] == event["operation"] and r["mechanism"] == client["profile"]
                and datetime.fromisoformat(r["utc"]) == ts]
    if len(receipts) != 1 or receipts[0]["decision"] != "complete":
        return "queue_for_review"
    return {"signed_record":code, "audit":receipts[0]["event_id"],
            "next_desk":client["desk"]}

def process(events, routes, audit, grants):
    permit, = [g for g in grants if g["record"] == "CAB-610"]
    return [(e["event_id"],reconcile(e,routes,audit,permit)) for e in events]
