'''本期公布、迟到补传与实验封套是三条不同账务路径。'''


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
