from collections import defaultdict


def receive(message, context):
    serials = {}
    conflicts = set()
    for zone, serial, bill, unit, count in message["folio"] + context["local_units"]:
        identity = (zone, serial)
        record = (bill, unit, count)
        if identity in serials and serials[identity] != record:
            conflicts.update((serials[identity][0], bill))
        else:
            serials[identity] = record

    counted = defaultdict(lambda: defaultdict(int))
    for bill, unit, count in serials.values():
        counted[bill][unit] += count
    official = defaultdict(list)
    for at, book, bill, units, total in context["receipts"]:
        if book == "desk":
            official[bill].append((at, units, total))

    bills = {}
    for bill, manifest in context["manifest"].items():
        row = {"piece_counts": dict(counted[bill]), "matched_receipt": None}
        if bill in conflicts or counted[bill] != manifest:
            state = "reconcile_area_records"
        elif not official[bill]:
            state = "waiting_for_current_receipt"
        else:
            at, units, total = max(official[bill])
            if sorted(units) != sorted(manifest) or total != sum(manifest.values()):
                state = "receipt_detail_discrepancy"
            else:
                state = "ready_for_close_review"
                row["matched_receipt"] = at
        bills[bill] = dict(row, register_state=state)
    return {"bills": bills, "source_folio_digest": message["folio_digest"]}
