"""Static exhibit. Input rows are a retrieval.csv snapshot through the cutoff."""
def revision(value):
    if type(value) is int:
        return value if value > 0 else None
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 9:
        return int(value) or None
    return None


def confirmed(value):
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def verify_index(manifest, parts, signed):
    if not confirmed(signed):
        return "keep original"
    expected = manifest.get("manifest")
    edition = revision(manifest.get("revision"))
    group = (manifest.get("set"), manifest.get("copy"))
    if not all(group) or edition is None or not isinstance(expected, list) or not expected:
        return "keep original"
    if not all(isinstance(x, str) and x.strip() for x in expected) or len(set(expected)) != len(expected):
        return "keep original"
    rows = [p for p in parts if p.get("event") == "read"
            and (p.get("set"), p.get("copy")) == group
            and revision(p.get("revision")) == edition]
    names = [p.get("part") for p in rows]
    if len(names) != len(expected) or any(not isinstance(n, str) for n in names) or sorted(names) != sorted(expected):
        return "incomplete"
    return "ready for audit" if all(confirmed(p.get("digest_ok")) for p in rows) else "read again"
