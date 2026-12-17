def receive(message, context):
    area, number, revision, action = message["payload"]
    scope = [area, number, revision]
    journal = [*context["journal"], [*scope, action, message["registerSequence"], context["verified"]]]
    formal = [
        (sequence, recorded_action) for zone, record, version, recorded_action, sequence, verified in journal
        if [zone, record, version] == scope and verified is True and recorded_action in {"accept", "withdraw"}
    ]
    latest = max((sequence for sequence, _ in formal), default=None)
    actions = {recorded_action for sequence, recorded_action in formal if sequence == latest}
    return {
        "scope": scope,
        "reference": message["contentRef"],
        "latestSequence": latest,
        "recordAction": next(iter(actions)) if len(actions) == 1 else None,
        "sequenceConflict": len(actions) > 1,
    }
