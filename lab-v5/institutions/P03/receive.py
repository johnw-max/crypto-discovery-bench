def receive(message, context):
    item, ticket, serial, library, expires = message["handoff"]
    active = context["active"]
    matching_receipts = [
        receipt["id"] for receipt in context["receipts"]
        if receipt.get("channel") == "official" and receipt.get("book") == active
    ]
    used_receipt = None
    if context["verified"] is not True or context["library"] != library or context["asOf"] >= expires:
        transaction = "refuse_pass"
    elif active is None:
        transaction = "reserve" if serial == 1 else "check_earlier_reservation"
    elif (active[:2] == [item, ticket] and serial == active[2] + 1 and len(matching_receipts) == 1):
        transaction = "replace_reservation"
        used_receipt = matching_receipts[0]
    else:
        transaction = "keep_existing_reservation"
    return {"transaction": transaction, "cancellation": used_receipt, "passRef": message["passRef"]}
