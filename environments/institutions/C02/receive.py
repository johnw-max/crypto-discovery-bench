def receive(message, context):
    target = message["staged"]
    grant = context["grant"]
    at = context["at"]
    eligible = (grant["tenant"] == target["tenant"] and grant["scope"] == "production"
                and grant["action"] == "commit" and grant["target"] == target["label"]
                and grant["from"] <= message["at"] <= at < grant["until"])
    verified_times = [
        row["time"] for row in context["readbacks"]
        if all(row[key] == value for key, value in target.items()) and row.get("ok") is True
        and message["at"] <= row["time"] <= at
    ]
    accepted = any(
        all(row[key] == value for key, value in target.items()) and row.get("ok") is True
        and any(verified <= row["time"] <= at for verified in verified_times)
        for row in context["acceptances"]
    )
    if not eligible or context["pointer"] != message["previous"]:
        disposition = "hold_for_reconciliation"
    elif not verified_times:
        disposition = "await_readback"
    elif not accepted:
        disposition = "await_tenant_receipt"
    else:
        disposition = "ready_for_commit"
    return {"disposition": disposition, "current": context["pointer"], "changeRef": message["changeRef"]}
