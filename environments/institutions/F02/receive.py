def receive(message, context):
    receipts = {}
    for item in message["receipts"]:
        key = _receipt_key(item)
        previous = receipts.get(key)
        if previous is None or (previous["verified_at"] or "") < (item["verified_at"] or ""):
            receipts[key] = item
    needs = []
    for expected in context["wait_for"]:
        row = receipts.get(_receipt_key(expected))
        retention = context["retention_minutes"].get(expected["queue"])
        if row is None:
            state, reference = "receipt_unseen", None
        elif row["verified_at"] is None:
            state, reference = "verification_pending", row["relay_reference"]
        elif retention is None:
            state, reference = "queue_policy_unknown", row["relay_reference"]
        else:
            elapsed = _clock_seconds(row["verified_at"]) - _clock_seconds(row["received"])
            state = "verified_in_window" if 0 <= elapsed <= retention * 60 else "verify_window_review"
            reference = row["relay_reference"]
        needs.append(dict(expected, state=state, receipt_reference=reference))
    ready = bool(needs) and all(need["state"] == "verified_in_window" for need in needs)
    return {"batch": context["batch"], "dependencies": needs,
            "desk_state": "ready_for_clearing_review" if ready else "waiting_on_callback"}


def _receipt_key(item):
    return item["channel"], item["queue"], item["id"]


def _clock_seconds(value):
    hours, minutes, seconds = map(int, value.split(":"))
    return hours * 3600 + minutes * 60 + seconds
