from collections import defaultdict


def receive(message, context):
    versions = {}
    for *ticket, edition in context["ticket_editions"]:
        key = tuple(ticket)
        versions[key] = max(versions.get(key, 0), edition)

    rides = defaultdict(dict)
    for row in message["entries"]:
        if row["book"] == "desk":
            rides[tuple(row["ticket"])][row["ride_key"]] = row

    decisions = {}
    for request, day, line, train, ticket, edition, depart in context["requests"]:
        ticket_key = (day, line, train, ticket)
        required = context["stations"].get(line)
        if required is None or ticket_key not in versions:
            decisions[request] = {"desk_state": "unknown_ticket_scope"}
            continue
        late = [station for station in required if message["watermarks"].get(station, "") < depart]
        confirmed = sorted(
            row["id"] for row in rides[(*ticket_key, edition)].values() if row["station"] in required
        )
        if versions[ticket_key] != edition:
            state = "superseded_ticket"
        elif late:
            state = "waiting_for_station_ledger"
        elif confirmed:
            state = "formal_ride_found"
        else:
            state = "ready_for_refund_review"
        decisions[request] = {"desk_state": state, "behind": late, "ride_references": confirmed}
    return {"decisions": decisions}
