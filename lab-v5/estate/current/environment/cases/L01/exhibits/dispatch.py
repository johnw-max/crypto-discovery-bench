def handover(messages, policy, verify):
    """Group forwarder originals and independently signed replies by appointment."""
    originals, replies, anomalies = {}, {}, []
    for packet in messages:
        result = verify(packet)
        if not result:
            anomalies.append("signature")
            continue
        signer, body = result
        partner = body["carrier"]
        if body["scope"] != "production" or partner not in policy["carriers"]:
            continue
        key = (partner, body["consignment"], body["revision"], body["manifest"])
        if signer == policy["issuer"] and body["kind"] == "dispatch":
            originals.setdefault(key, []).append(body)
        elif signer == policy["carriers"][partner] and body["kind"] == "reply":
            replies.setdefault(key, []).append(body)
        else:
            anomalies.append(key)
    accepted = {}
    for key, rows in originals.items():
        group = key[:2]
        if key[2] != policy["current"].get("/".join(group)):
            continue
        matches = [r for r in replies.get(key,[]) if r["status"]=="taken" and r["at"]>=rows[0]["at"]]
        if len(rows)==1 and len(matches)==1:
            accepted.setdefault(group,[]).append(matches[0]["reference"])
    return {g:v[0] for g,v in accepted.items() if len(v)==1}, anomalies
