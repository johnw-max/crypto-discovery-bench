"""Settlement desk intake."""

from collections import Counter


def settlement_key(row):
    return tuple(row[field] for field in (
        "order", "day", "environment", "account", "currency", "units", "amount"
    ))


def receive(message, context):
    cash = [row for row in message["receipts"] if row["time"] <= context["asof"]]
    custody = [row for row in context["custodyDesk"] if row["time"] <= context["asof"]]
    custody_count = Counter(settlement_key(row) for row in custody)
    paired, pending = [], []
    for row in custody:
        key = settlement_key(row)
        by_order = [receipt for receipt in cash if receipt["order"] == row["order"]]
        matched = [receipt for receipt in by_order if settlement_key(receipt) == key]
        final = [receipt for receipt in matched if receipt["state"] == "final"]
        timely = [receipt for receipt in final if receipt["time"] < context["cutoff"]]
        slot = {"order": row["order"], "environment": row["environment"]}
        if custody_count[key] != 1 or len(timely) > 1:
            reason = "duplicate"
        elif row["time"] >= context["cutoff"] or (final and not timely):
            reason = "after-cutoff"
        elif timely:
            paired.append(slot)
            continue
        elif matched:
            reason = "provisional"
        elif by_order:
            reason = "cash-details-differ"
        else:
            reason = "cash-unavailable"
        pending.append({"order": row["order"], "reason": reason})
    return {"asof": context["asof"], "paired": paired, "open": pending}
