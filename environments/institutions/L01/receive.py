def receive(message, context):
    current = {}
    for row in message["bills"]:
        key = row["carrier"], row["bill"]
        if key not in current or current[key]["edition"] < row["edition"]:
            current[key] = row

    accepted = {}
    for at, carrier, bill, edition, manifest, action, lane in context["receipts"]:
        if action == "take" and lane == "desk":
            accepted.setdefault((carrier, bill, edition, manifest), at)

    shipments = {}
    for key, record in current.items():
        at = accepted.get((*key, record["edition"], record["manifest"]))
        shipments.setdefault(key[0], {})[key[1]] = {
            "edition": record["edition"], "formal_take_at": at, "document_index": record["index"]
        }
    return {"shipments": shipments}
