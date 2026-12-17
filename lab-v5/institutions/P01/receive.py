def receive(message, context):
    district, number, version = context["permit"]
    if (district != context["district"] or district != message["district"]
            or message["batch"] < context["minimum"] or context["permitVerified"] is not True
            or context["listVerified"] is not True or message["revocations"] is None):
        disposition = "refer_to_desk"
    elif any((row["number"], row["version"]) == (number, version) for row in message["revocations"]):
        disposition = "revoked"
    else:
        disposition = "valid_on_batch"
    return {
        "disposition": disposition,
        "editionChecked": version,
        "batch": message["batch"],
        "listRef": message["snapshotDigest"],
    }
