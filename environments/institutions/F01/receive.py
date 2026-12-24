'''Reporting desk intake for a settlement batch.'''


def receive(message, context):
    if message["batch"] != context["controlBatch"]:
        return {"dispatch": "unrelated-batch", "lastReceipt": None}
    matching = [notice for notice in message["notices"]
                if notice["number"] == context["responseNumber"]
                and notice["batch"] == context["controlBatch"] and notice["accepted"]]
    receipt = message["checkedReceipt"]
    if receipt is None:
        return {"dispatch": "waiting-for-receipt-check", "lastReceipt": None}
    return {"lastReceipt": receipt["label"],
            "dispatch": "ready" if len(matching) == 1 else "waiting-for-clearing-reply"}
