def receive(message, context):
    at, *scope = context["query"]
    decisions = []
    invalid = False
    for envelope in message["envelopes"]:
        time, fonds, number, revision, serial, action, names, signed, may_copy = envelope["raw"]
        if [fonds, number, revision] != scope or time > at:
            continue
        approvers = {name.strip() for name in names.split(",") if name.strip()}
        if not serial.isascii() or not serial.isdecimal() or signed not in {"true", "false"} or may_copy not in {"true", "false"}:
            invalid = True
        elif signed == "true":
            decisions.append((int(serial), action, approvers, may_copy == "true"))
    highest = max((entry[0] for entry in decisions), default=None)
    latest = {(action, frozenset(names), may_copy) for serial, action, names, may_copy in decisions if serial == highest}
    if invalid or len(latest) != 1:
        return {"decision": "refer", "registration": None, "serial": highest}

    action, names, may_copy = next(iter(latest))
    registration = {
        code for time, fonds, number, revision, code in context["registrations"]
        if time <= at and [fonds, number, revision] == scope
    }
    if action == "hold":
        decision = "hold"
    elif action != "open" or len(names) < 2:
        decision = "refer"
    elif not may_copy:
        decision = "reading_only"
    elif len(registration) != 1:
        decision = "refer"
    else:
        decision = "prepare_copy_certificate"
    registration_code = next(iter(registration)) if decision == "prepare_copy_certificate" else None
    return {"decision": decision, "registration": registration_code, "serial": highest}
