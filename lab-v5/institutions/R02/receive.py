def receive(message, context):
    retained = dict(context["book"])
    differences = []
    posted_cents = 0
    arrivals = [dict(row, arrived=context["received_at"]) for row in message["rows"]]
    for record in sorted(arrivals + context["other_intake"], key=lambda row: row["arrived"]):
        serial = record["serial"]
        if serial not in retained:
            retained[serial] = record["sale"]
            posted_cents += record["cents"]
        elif retained[serial] != record["sale"]:
            differences.append({"serial": serial, "store": record["store"],
                                "extra_sale": record["sale"], "cents": record["cents"]})
    return {"upload": message["upload"], "retained": retained,
            "differences": differences, "posted_cents": posted_cents}
