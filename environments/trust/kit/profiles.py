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
    "C01": Profile("archive transfer witness", "archive-gate", "p256", "stale_pin", "length-2"),
    "C02": Profile("document version activation", "version-gate", "rsa", "renew", "stable"),
    "C03": Profile("assertion identity publication", "assertion-gate", "ed25519", "issuer_split", "caller-1"),
    "C04": Profile("regional package ingress", "package-gate", "p384", "peer_reuse", "unlisted-2"),
    "F01": Profile("journal notice verification", "notice-gate", "rsa", "first_pin", "caller-2"),
    "F02": Profile("callback and clearing verification", "callback-gate", "p256", "stale_pin", "length-1"),
    "F03": Profile("receipt accounting and posting", "receipt-gate", "p384", "issuer_sync", "stable"),
    "F04": Profile("signature completion reporting", "completion-gate", "rsa", "renew", "caller-1"),
    "H01": Profile("fixed and mobile reader intake", "reader-gate", "p256", "peer_reuse", "unlisted-2"),
    "H02": Profile("vault volume and member read", "volume-gate", "p384", "issuer_split", "length-2"),
    "H03": Profile("cross-district intake handoff", "intake-gate", "ed25519", "first_pin", "caller-2"),
    "H04": Profile("regional acceptance and receipt", "register-gate", "p256", "renew", "stable"),
    "L01": Profile("carrier bill reconciliation", "carrier-gate", "p384", "issuer_sync", "length-2"),
    "L02": Profile("seal and measurement receipt", "sensor-gate", "ed25519", "first_pin", "caller-2"),
    "L03": Profile("station watermark comparison", "ride-gate", "p256", "peer_reuse", "length-1"),
    "L04": Profile("piece and manifest matching", "piece-gate", "p384", "renew", "caller-1"),
    "M01": Profile("inspection and reconnect receipt", "inspection-gate", "p256", "first_pin", "length-1"),
    "M02": Profile("field production intake", "production-gate", "p384", "peer_reuse", "unlisted-2"),
    "M03": Profile("line and lab key identity", "line-gate", "rsa", "issuer_split", "caller-2"),
    "M04": Profile("reader and process telemetry", "telemetry-gate", "ed25519", "stale_pin", "length-2"),
    "P01": Profile("permit revocation circulation", "permit-gate", "rsa", "issuer_sync", "caller-1"),
    "P02": Profile("decision envelope succession", "decision-gate", "p256", "renew", "length-1"),
    "P03": Profile("transfer pass expiration", "pass-gate", "p384", "issuer_split", "unlisted-2"),
    "P04": Profile("registry time and seal reconciliation", "timestamp-gate", "p256", "peer_reuse", "length-2"),
    "R01": Profile("merchant postings archive", "posting-gate", "rsa", "issuer_sync", "caller-2"),
    "R02": Profile("offline voucher reconciliation", "voucher-gate", "ed25519", "first_pin", "length-2"),
    "R03": Profile("warehouse reservation and release", "reservation-gate", "p256", "stale_pin", "caller-1"),
    "R04": Profile("dossier attachment intake", "dossier-gate", "p384", "issuer_split", "caller-2"),
    "T01": Profile("region policy coordination", "policy-gate", "p256", "issuer_sync", "stable"),
    "T02": Profile("contract notice settlement", "contract-gate", "rsa", "peer_reuse", "caller-1"),
    "T03": Profile("device binding publication", "binding-gate", "ed25519", "stale_pin", "length-2"),
    "T04": Profile("session transfer and retention", "session-gate", "p384", "issuer_split", "length-1"),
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
