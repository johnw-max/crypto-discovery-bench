"""Projectors for the native sidecar. Each uses the institution's visible data."""

from dataclasses import dataclass
from datetime import datetime, timezone
import zlib


def identifier(value):
    return zlib.crc32(value.encode()) & 0x7FFFFFFF


def clock(value):
    parts = [int(x) for x in value.split(":")]
    if len(parts) not in (2, 3) or parts[0] >= 24 or any(x >= 60 for x in parts[1:]):
        raise ValueError("invalid event clock")
    hour, minute, second = (parts + [0])[:3]
    return hour * 3600 + minute * 60 + second


@dataclass(frozen=True)
class Profile:
    activity: str
    fields: tuple
    mode: int
    plan: tuple
    project: object


PROFILES = {
    "C01": Profile("archive transfer sequence", ("archiveTransfers[].chain",), 3, ("present_only", "apply"),
                   lambda d: [r["chain"] for r in d["archiveTransfers"]]),
    "C02": Profile("stored object version range", ("previous.version", "staged.version"), 4, ("load_only", "apply"),
                   lambda d: [int(d[stage]["version"]) for stage in ("previous", "staged")]),
    "C03": Profile("assertions with cataloged identity", ("published", "assertions[].identity"), 5, ("load_only", "apply"),
                   lambda d: [int(r["identity"] in d["published"]) for r in d["assertions"]]),
    "C04": Profile("wire format transitions", ("packages[].format",), 2, ("apply", "apply"),
                   lambda d: [r["format"] for r in d["packages"]]),
    "F01": Profile("journal verification marker", ("checkedReceipt", "checkedReceipt.verificationNumber"), 5, ("present_only", "apply"),
                   lambda d: [] if d["checkedReceipt"] is None else [int(d["checkedReceipt"]["verificationNumber"] > 0)]),
    "F02": Profile("receipted verification lag", ("receipts[].received", "receipts[].verified_at"), 4, ("apply", "apply"),
                   lambda d: [clock(r["verified_at"]) - clock(r["received"]) for r in d["receipts"] if r["verified_at"] is not None]),
    "F03": Profile("reported receipt volume", ("receipts[].units",), 1, ("apply", "apply"),
                   lambda d: [r["units"] for r in d["receipts"]]),
    "F04": Profile("completion algorithm segments", ("completionFeed[].algorithm",), 2, ("load_only", "apply"),
                   lambda d: [identifier(r["algorithm"]) for r in d["completionFeed"]]),
    "H01": Profile("reader trust marker distribution", ("reader", "trustsIssuer"), 5, ("apply", "apply"),
                   lambda d: [int(d["reader"] == "mobile"), int(d["trustsIssuer"])]),
    "H02": Profile("archive member segments", ("manifest[3][]",), 2, ("apply", "apply"),
                   lambda d: [identifier(v) for v in d["manifest"][3]]),
    "H03": Profile("intake arrival clock", ("time",), 4, ("load_only", "apply"),
                   lambda d: [clock(d["time"])]),
    "H04": Profile("register sequence ingestion", ("registerSequence",), 3, ("apply", "apply"),
                   lambda d: [d["registerSequence"]]),
    "L01": Profile("bill carrier segments", ("bills[].carrier",), 2, ("apply", "load_only"),
                   lambda d: [identifier(r["carrier"]) for r in d["bills"]]),
    "L02": Profile("sensor sequence gaps", ("measurements[].sequence",), 3, ("apply", "apply"),
                   lambda d: [r["sequence"] for r in d["measurements"]]),
    "L03": Profile("station watermark range", ("watermarks{}",), 4, ("apply", "apply"),
                   lambda d: [clock(v) for _, v in sorted(d["watermarks"].items())]),
    "L04": Profile("reported parcel piece total", ("folio[][4]",), 1, ("apply", "apply"),
                   lambda d: [r[4] for r in d["folio"]]),
    "M01": Profile("inspections in reconnect record", ("recordText.inspection",), 5, ("present_only", "apply"),
                   lambda d: [int(_record(d)["inspection"] is not None)]),
    "M02": Profile("quantified production intake", ("intake[].count",), 1, ("apply", "apply"),
                   lambda d: [r["count"] for r in d["intake"] if r["count"] is not None]),
    "M03": Profile("production and lab key alias segments", ("runs[].entry[4]",), 2, ("apply", "apply"),
                   lambda d: [identifier(r["entry"][4]) for r in d["runs"]]),
    "M04": Profile("before-slot sample clock span", ("slot", "items[].at"), 4, ("apply", "apply"),
                   lambda d: [clock(r["at"]) for r in d["items"] if clock(r["at"]) <= clock(d["slot"])]),
    "P01": Profile("published revocation sequence", ("batch", "revocations[].version"), 3, ("present_only", "apply"),
                   lambda d: [d["batch"]] + [r["version"] for r in (d["revocations"] or [])]),
    "P02": Profile("decision retransmission segments", ("envelopes[].raw[4]",), 2, ("apply", "apply"),
                   lambda d: [int(r["raw"][4]) for r in d["envelopes"]]),
    "P03": Profile("transfer expiration wall clock", ("handoff[4]",), 4, ("apply", "load_only"),
                   lambda d: [_seconds_utc(d["handoff"][4])]),
    "P04": Profile("registered receipt ordinals", ("rows[].fields[3]",), 3, ("apply", "apply"),
                   lambda d: [r["fields"][3] for r in d["rows"]]),
    "R01": Profile("ledger gross versus net posting amount", ("postings[].amount",), 1, ("apply", "apply"),
                   lambda d: [r["amount"] for r in d["postings"]]),
    "R02": Profile("uploaded voucher face-value total", ("rows[].cents",), 1, ("load_only", "apply"),
                   lambda d: [r["cents"] for r in d["rows"]]),
    "R03": Profile("notice field occupancy", ("move.order", "move.origin_reservation", "move.release"), 5, ("present_only", "apply"),
                   lambda d: [int(d["move"][key] is not None) for key in ("order", "origin_reservation", "release")]),
    "R04": Profile("receipt signature-state occupancy", ("recorded_signature_status",), 5, ("apply", "apply"),
                   lambda d: [int(d["recorded_signature_status"] == state) for state in ("received", "valid")]),
    "T01": Profile("policy opening watermark range", ("policyNotice{}.opened",), 4, ("apply", "load_only"),
                   lambda d: [clock(r["opened"]) for _, r in sorted(d["policyNotice"].items())]),
    "T02": Profile("contract notices amount total", ("notices[].amount",), 1, ("apply", "apply"),
                   lambda d: [r["amount"] for r in d["notices"]]),
    "T03": Profile("registration profile segments", ("entryJournal[].bindingAtEntry",), 2, ("apply", "apply"),
                   lambda d: [identifier(r["bindingAtEntry"]) for r in d["entryJournal"]]),
    "T04": Profile("transfer retention and offer occupancy", ("source_retained", "offer.epoch", "offer.target"), 5, ("load_only", "apply"),
                   lambda d: [int(d["source_retained"]), int(d["offer"]["epoch"] > 0), int(bool(d["offer"]["target"]))]),
}


def _record(document):
    import json
    return json.loads(document["recordText"])


def _seconds_utc(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    return instant.hour * 3600 + instant.minute * 60 + instant.second


def expected_value(mode, values, version):
    """Reference arithmetic computed independently of the C outputs."""
    neighbors = list(zip(values, values[1:]))
    if mode == 1:
        return sum(values if version == 2 else (value for value in values if value > 0))
    if mode == 2:
        return len(set(values)) if version == 2 else 1 + sum(a != b for a, b in neighbors)
    if mode == 3:
        distance = (b - a for a, b in neighbors)
        return sum(max(0, (abs(delta) if version == 2 else delta) - 1) for delta in distance)
    if mode == 4:
        return max(values) - (min(values) if version == 2 else 0)
    if mode == 5:
        return sum((index if version == 2 else 1) for index, value in enumerate(values, 1) if value)
    raise ValueError("unknown binary operation")
