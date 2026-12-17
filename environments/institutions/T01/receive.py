'''配置已发、终端回执、业务能用各需自己的记录。'''


def receive(message, context):
    live_probes = {session for _, session, event in context["probeLog"] if event == "household_probe"}
    delivered = {session: policy for _, session, policy in context["deliveryLog"]}
    regions = {}
    for session, notice in message["policyNotice"].items():
        observed = delivered.get(session)
        probed = session in live_probes
        if observed is None:
            state = "awaiting-policy-receipt"
        elif observed != notice["policy"]:
            state = "unexpected-policy"
        elif not probed:
            state = "awaiting-household-probe"
        elif session not in context.get("authorizations",[]):
            state = "awaiting-authorization"
        else:
            state = "confirmed"
        regions[notice["region"]] = {"probeObserved": probed, "policySeen": observed, "state": state}
    return {"regions": regions}
