def receive(message, context):
    district = message["district"]
    month = message["month"]
    applicant = message["applicant"]
    edition = message["edition"]
    key = [district, month, applicant, edition]
    replies = [
        report for report in context["foreignReplies"]
        if report["key"] == key and report.get("verified") is True
    ]
    snapshot = context["snapshot"]
    if len(replies) == 1:
        eligibility = replies[0]["status"]
    elif (not replies and applicant and type(edition) is int and edition > 0
          and snapshot == [district, month, edition, True] and snapshot[3] is True
          and context["rows"].count(key) == 1):
        eligibility = "on_roster"
    else:
        eligibility = None
    return {
        "caseKey": message["caseKey"],
        "progress": message["channel"],
        "eligibility": eligibility,
        "reviewNeeded": eligibility is None,
        "registeredRelay": context.get("relayRegistration", {}).get("current"),
    }
