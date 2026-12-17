def receive(message, context):
    desk = context["desk"]
    merchant_totals = {}
    for row in message["postings"]:
        merchant = row["merchant"]
        merchant_totals[merchant] = merchant_totals.get(merchant, 0) + row["amount"]

    positive_total = sum(amount for amount in merchant_totals.values() if amount > 0)
    carried = {merchant: amount for merchant, amount in merchant_totals.items() if amount < 0}
    if desk.get("instruction") == "suspend":
        queue = "suspended"
    elif message["batch"] != desk["batch"] or positive_total <= 0 or positive_total != desk["declared"]:
        queue = "reconcile"
    elif desk["book"] != "live" or desk["format"] != desk["production_format"]:
        queue = "format_review"
    elif len(set(desk["reviewers"])) < 2:
        queue = "awaiting_second_review"
    else:
        queue = "ready_for_desk_signing"
    return {"batch": message["batch"], "queue": queue, "positive_total": positive_total,
            "carry_forward": carried, "signing_format": desk["format"],
            "ledger_fingerprint": message["fingerprint"]}
