"""The bridge checks delivery against regional routes and its own outbound register."""


def receive(message, context):
    queues = {(region, terminal): queue for region, terminal, _, queue in context["routes"]}
    dispatch = {(region, queue, connection, batch): method
                for region, queue, connection, batch, _, method in context["localDispatch"]}
    reports = []
    for package in message["packages"]:
        session = package["connectionRecord"]
        region = package["region"]
        if region != context["region"] or session is None:
            continue
        queue = queues.get((region, session["terminal"]))
        method = dispatch.get((region, queue, package["connection"], package["batch"]))
        if package["format"] != context["format"]:
            state = "format-return"
        elif method is None:
            state = "pending-dispatch"
        else:
            state = "dispatched"
        reports.append({"batch": package["batch"], "queue": queue, "queueState": state,
                        "ingress": session["ingress"], "egress": method})
    return {"jobs": reports}
