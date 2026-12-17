from collections import defaultdict


def receive(message, context):
    lot = [message["site"], message["box"], message["seal"]]
    lower, upper = context["required"]
    cold, warm = context["range_celsius"]
    readings = defaultdict(set)
    unverified = set()
    for row in message["measurements"]:
        seq = row["sequence"]
        if lower <= seq <= upper:
            readings[seq].add(row["temperature"])
            if row["signature"] != "valid":
                unverified.add(seq)
    missing = sorted(set(range(lower, upper + 1)).difference(readings))
    conflicting = sorted(seq for seq, values in readings.items() if len(values) > 1)
    excursions = sorted(seq for seq, values in readings.items() if any(not cold <= temp <= warm for temp in values))
    slips = [row for row in context["store_slips"] if row[:3] == lot]
    if conflicting or excursions:
        docket = "exception_review"
    elif missing or not slips:
        docket = "waiting_for_records"
    else:
        docket = "verification_review"
    return {"lot": lot, "docket": docket, "missing_sequences": missing,
            "conflicting_sequences": conflicting, "temperature_excursions": excursions,
            "slip_arrival": slips[0][3] if slips else None, "unverified_sequences": sorted(unverified),
            "verified_store_slip": any(slip[4] == "valid" for slip in slips),
            "ingest_checksum": message["ingest_checksum"]}
