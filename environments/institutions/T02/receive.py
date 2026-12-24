'''Match contract, currency and batch number. Receipt alone cannot clear a batch.'''


def receive(message, context):
    reply_book = {}
    for batch, contract, currency, state, amount in context["counterpartyReplies"]:
        reply_book.setdefault((contract, currency, batch), []).append((state, amount))
    cleared = {}
    for notice in message["notices"]:
        key = notice["contract"], notice["currency"], notice["batch"]
        replies = reply_book.get(key, [])
        if not replies:
            result = "missing-current-reply"
        elif len(replies) > 1:
            result = "ambiguous-reply"
        else:
            state, amount = replies[0]
            if state != "approved":
                result = "receipt-only"
            else:
                result = "balanced" if amount == notice["amount"] else "amount-conflict"
        cleared[notice["batch"]] = {"clearing": result, "amount": notice["amount"]}
    return {"batches": cleared}
