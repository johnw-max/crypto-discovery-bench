'''Signing activity intake for Claims Assessment.'''


def receive(message, context):
    completed = {}
    other = 0
    for event in message["completionFeed"]:
        if event["caller"] != context["caller"]:
            other += 1
            continue
        completed.setdefault((event["document"], event["profile"]), []).append(event)
    matched, open_requests = [], []
    for record in context["pending"]:
        events = completed.get((record["document"], record["profile"]), [])
        if len(events) == 1:
            matched.append({**record, "algorithm": events[0]["algorithm"]})
        else:
            open_requests.append(record["document"])
    return {"matched": matched, "pending": open_requests, "otherCallerCount": other}
