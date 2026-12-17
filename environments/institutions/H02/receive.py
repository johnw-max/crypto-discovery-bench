import hashlib
import json
from collections import Counter


def receive(message, context):
    manifest = message["manifest"]
    volume, copy, revision, members = manifest
    approved = context["approved"]
    same_volume = [volume, copy, revision] == [approved["volume"], approved["copy"], approved["revision"]]
    actual_ref = hashlib.sha256(json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    if (not same_volume or type(revision) is not int or revision <= 0
            or not approved["from"] <= context["asOf"] <= approved["until"]
            or not members or any(not member.strip() for member in members) or len(members) != len(set(members))
            or context["intakeSignatureCheck"] is not True or message["manifestRef"] != actual_ref):
        return {"routing": "keep_catalog", "missing": None}

    rows = [
        (part, digest_ok) for time, row_volume, row_copy, row_revision, part, digest_ok, operation in context["reads"]
        if approved["from"] <= time <= context["asOf"] and operation == "read"
        and [row_volume, row_copy, row_revision] == [volume, copy, revision]
    ]
    counts = Counter(part for part, _ in rows)
    absent = [part for part in members if not counts[part]]
    if counts != Counter(members):
        routing = "reconcile_reads"
    elif any(digest_ok is not True for _, digest_ok in rows):
        routing = "repeat_read"
    else:
        routing = "send_for_audit"
    return {"routing": routing, "missing": absent}
