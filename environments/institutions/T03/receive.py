'''Match warehouse acknowledgements and usage postings by session. A receipt after rollback cannot be applied to an earlier session.'''


def receive(message, context):
    warehouse = {tuple(sample) for sample in context["warehouseChecks"]}
    posted = {tuple(entry) for entry in context["postingLog"]}
    activity = {}
    delivered = set()
    for entry in message["entryJournal"]:
        at, device = entry["at"], entry["device"]
        key = at, device
        delivered.add(key)
        if entry["bindingAtEntry"] != entry["profile"]:
            state = "missing-matching-binding"
        elif key in posted:
            state = "posted"
        elif key in warehouse:
            state = "ready-for-usage-review"
        else:
            state = "needs-warehouse-check"
        activity[f"{at}/{device}"] = {"profile": entry["profile"], "reconciliation": state,
                                       "postingSeen": key in posted}
    return {"activity": activity, "postingsOutsideDelivery": len(posted - delivered)}
