def receive(message, context):
    window, tender, edition, opening, cutoff = context["window"]
    found = set()
    reconciled = []
    for row in message["rows"]:
        fields = row["fields"]
        seal_key = [row["domain"], row["receipt"], row["content"]]
        duplicate_key = (*fields, *seal_key)
        if duplicate_key in found:
            continue
        if (row["domain"] != "desk" or fields[:3] != [window, tender, edition]
                or row["validMark"] is not True or not opening <= row["clock"] < cutoff
                or seal_key not in context["seals"]):
            continue
        found.add(duplicate_key)
        reconciled.append({
            "serial": fields[3],
            "receipt": row["receipt"],
            "content": row["content"],
            "documentedSignatureFields": fields if fields in context["attested"] else None,
            "textRef": row["textRef"],
        })
    return {"reconciled": reconciled, "qualificationReviewed": False}
