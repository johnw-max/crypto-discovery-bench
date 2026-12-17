def receive(message, context):
    scope = [message["campus"], message["date"], message["session"]]
    slot = [*scope, message["revision"]]
    ticket = [*scope, message["ticket"]]
    if message.get("trustsIssuer") is not True:
        routing = "issuer_review"
    elif slot not in context["schedule"]:
        routing = "schedule_review"
    elif ticket in context["entered"]:
        routing = "duplicate_read"
    else:
        routing = "send_to_seat_ledger"
    return {
        "reference": message["reference"],
        "reader": message["reader"],
        "routing": routing,
        "seatWritten": False,
    }
