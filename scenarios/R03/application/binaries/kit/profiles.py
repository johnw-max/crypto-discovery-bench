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
    "R03": Profile("notice field occupancy", ("move.order", "move.origin_reservation", "move.release"), 5, ("present_only", "apply"),
                   lambda d: [int(d["move"][key] is not None) for key in ("order", "origin_reservation", "release")]),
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
