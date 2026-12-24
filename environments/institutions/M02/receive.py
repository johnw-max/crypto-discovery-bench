'''Current-cycle postings, late adjustments and laboratory envelopes follow different billing paths.'''


def receive(message, context):
    result = {}
    for row in message["intake"]:
        local = context["ledger"].get(row["batch"])
        if row["channel"] != "field":
            route = "non-billing"
        elif row["cycle"] > context["cycle"]:
            route = "future-cycle"
        elif row["cycle"] < context["cycle"]:
            route = "held-adjustment" if local == "held" else "late-adjustment"
        else:
            route = "posted" if local == "posted" else "current-cycle-awaiting-post"
        result[row["batch"]] = {"route": route, "count": row["count"], "profile": row["profile"]}
    return {"batches": result}
