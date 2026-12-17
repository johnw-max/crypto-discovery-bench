def till(serial, cents, verified, seen):
    if not verified or cents != 200:
        return "manual"
    if serial in seen:
        return "repeat_local"
    seen.add(serial)
    return "approved_offline"
