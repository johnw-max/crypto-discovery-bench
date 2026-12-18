"""Institution-specific purpose, identity plans, and inventory source differences."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Profile:
    activity: str
    artifact: str
    kind: str
    identity: str
    inventory: str


PROFILES = {
    "R03": Profile("warehouse reservation and release", "reservation-gate", "p256", "stale_pin", "caller-1"),
}


def layout(profile, stage):
    if stage == 1:
        return ("leafA", "rootA", "a", None if profile.identity == "first_pin" else "a", "neighbor")
    return {
        "stale_pin": ("leafB", "rootA", "b", "a", "neighbor"),
        "renew": ("leafA2", "rootA", "a", "a", "neighbor"),
        "issuer_split": ("leafB2", "rootA", "b", "b", "neighbor"),
        "issuer_sync": ("leafB2", "rootB", "b", "b", "neighbor"),
        "peer_reuse": ("leafA", "rootA", "a", "a", "a"),
        "first_pin": ("leafA", "rootA", "a", "a", "neighbor"),
    }[profile.identity]
