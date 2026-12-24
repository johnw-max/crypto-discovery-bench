'''The workstation requires cached material and an application receipt on the same desktop.'''


def receive(message, context):
    caches = set(context["cache"])
    acknowledged = {tuple(receipt) for receipt in context["appReceipts"]}
    confirmed = []
    for assertion in message["assertions"]:
        if assertion["audience"] != context["desktop"] or assertion["identity"] not in caches:
            continue
        key = assertion["audience"], assertion["assertion"]
        if key in acknowledged:
            confirmed.append({"assertion": assertion["assertion"], "identity": assertion["identity"]})
    return {"missingFromLocalCache": sorted(set(message["published"]) - caches), "appConfirmed": confirmed}
