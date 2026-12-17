def reserve(order, zone, events):
    active = events.get(order)
    if active and active["zone"] != zone and not active.get("cancel_ref"):
        return "blocked_missing_release"
    if active and active["zone"] == zone and not active.get("cancel_ref"):
        return active["slot"]
    return "ask_for_slot"
