def receive(message, context):
    offer = message["offer"]
    receiver = context["receiver"]
    accepted = None
    if offer["lane"] != receiver["lane"] or offer["target"] != receiver["target"]:
        control = "wrong_receiver_scope"
    elif offer["epoch"] != receiver["epoch"]:
        control = "context_epoch_mismatch"
        accepted = False
    else:
        rows = [row["accepted"] for row in context["receipts"] if _same_offer(row, offer)]
        accepted = rows[-1] if rows else None
        control = "receipt_recorded" if rows else "awaiting_receipt"

    probes = [row["result"] for row in context["probes"] if _same_offer(row, offer)]
    probe = probes[-1] if probes else None
    bills = {
        row["id"]: row for row in context["charges"]
        if row["lane"] == offer["lane"] and row["session"] == offer["session"]
    }
    effective = sorted(bill for bill, row in bills.items() if row["state"] == "effective")
    reversing = sorted(bill for bill, row in bills.items() if row["action"] == "reversal requested")
    signed = context["signoffs"]
    handoff_complete = (accepted is True and probe == "pass" and len(effective) == 1
                        and signed is not None and {"P", "Q"}.issubset(signed))
    return {"session": offer["session"], "control": control, "probe": probe,
            "source_retained": message["source_retained"], "effective_bills": effective,
            "reversals_requested": reversing, "signoffs": signed, "handoff_complete": handoff_complete,
            "context_reference": message["context_reference"]}


def _same_offer(record, offer):
    return all(record.get(field) == offer[field] for field in ("lane", "transfer", "session"))
