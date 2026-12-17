def receive(message, context):
    attachment = message["attachment"]
    file = context["file"]
    signature_state = message["recorded_signature_status"]
    same_item = attachment["case"] == file["case"] and attachment["object"] == file["object"]
    awaiting = []
    if not same_item:
        queue = "identity_discrepancy"
    else:
        if signature_state != "valid":
            awaiting.append("signature_verification")
        for duty in ("warehouse", "ledger"):
            if context.get(duty) != "confirmed":
                awaiting.append(duty)
        queue = "review_queue" if awaiting else "ready_for_refund_review"
    return {"case": file["case"], "report": attachment["report"], "queue": queue,
            "recorded_signature_status": signature_state, "awaiting": awaiting,
            "dossier_index": message["dossier_index"]}
