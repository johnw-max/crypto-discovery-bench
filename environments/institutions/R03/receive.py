def receive(message, context):
    move = message["move"]
    order = move["order"]
    original = context["open_reservation"].get(order)
    release = context["release_docket"].get(move["release"])
    slot = context["available_slot"]
    confirm = original is not None and original == move["origin_reservation"] and release == {
        "order": order, "reservation": original
    }
    if not confirm:
        status, hold = "awaiting_origin_release", None
    elif slot is None or slot["order"] != order:
        status, hold = "awaiting_available_slot", None
    else:
        status, hold = "held", slot["ref"]
    return {"order": order, "reservation": hold, "inventory_state": status,
            "request_token": message["request_token"]}
