"""Batch-scoped closing desk. All receipt dispositions are inputs, not new signatures."""
def close_day(batch, events, policy):
    seen = set()
    accepted = set()
    receipt = None
    cleared = False
    for e in events:
        if e["batch"] != batch or e["scope"] != "live" or e["id"] in seen:
            continue
        seen.add(e["id"])
        kind = e["kind"]
        if kind in policy["feeds"] and e["source"] == policy["feeds"][kind] and e["accepted"]:
            accepted.add(kind)
        elif kind == "close" and e["source"] == "close-a" and set(policy["feeds"]) == accepted:
            if e["signed"] and e["profile"] in policy["profiles"] and not receipt:
                receipt = e["receipt"]
        elif kind == "verify" and receipt and e["receipt"] == receipt:
            if e["source"] == "clear-a" and e["accepted"]:
                cleared = True
        elif kind == "ack" and cleared and e["source"] == "clear-a":
            if e["accepted"] and e["ack_id"] == policy["expected_ack"][batch]:
                return {"state":"ready_for_dispatch","batch":batch,"ack":e["ack_id"]}
    return {"state":"waiting","received":sorted(accepted),"close_receipt":receipt,"cleared":cleared}

def custody(record, historical, route):
    if historical:
        if record["operation"] != "verify" or record["issuer"] != route["retained_issuer"]:
            return "manual_review"
        return "read_only" if record["verified"] else "hold_original"
    if not record["wrapped"] or not record["encrypted"]:
        return "return_to_publisher"
    return "recorded" if record["timestamp_received"] else "await_timestamp"
