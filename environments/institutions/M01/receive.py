'''Check the line record against the job ticket and sign-off register.'''

import hashlib
import hmac
import json


def receive(message, context):
    record = message["recordText"]
    if not hmac.compare_digest(hashlib.sha512(record.encode("utf-8")).hexdigest(), message["recordChecksum"]):
        return {"qualityState": "invalid-transfer"}
    body = json.loads(record)
    station = context["station"]
    eligible = body["line"] == station["line"] and body["package"] == station["permittedPackage"]
    reconnected = eligible and bool(body["reconnectAt"])
    article = body["inspection"]
    signatures = context["qualityRegister"].get(article, [])
    if not reconnected:
        state = "reconnect-unconfirmed"
    elif article is None:
        state = "awaiting-first-article"
    elif not set(station["required"]).issubset(signatures):
        state = "awaiting-signoff"
    else:
        state = "quality-record-complete"
    return {"lot": station.get("lot"), "article": article, "reconnected": reconnected, "qualityState": state}
