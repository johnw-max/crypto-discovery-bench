"""Read-only revalidation of the existing F04 claims archive edge/origin link."""
import ipaddress
import re


def path_for(token):
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise ValueError("invalid local revalidation token")
    return "/archive/2/revalidate/" + token


def local_peer(peer):
    return ipaddress.IPv4Address(peer["ip"]).is_loopback and peer["dns"].endswith(".test")


def evidence(route, normal, original_origins, token, response, repeat, edge_delta, origin_delta):
    """Validate the comparison without importing or invoking network code."""
    path = path_for(token)
    peer, upstream = route["peer"], route["upstream"]
    digest = route["reply"]["sha256"]
    if not (
        route["policy"] == "cached" and route["sampled"] is False
        and peer["dns"] == "claims-review.indemnity.test"
        and upstream["dns"] == "indemnity-records.indemnity.test"
        and local_peer(peer) and local_peer(upstream)
        and normal == {"name": peer["dns"], "status": 200, "sha256": digest, "origin": None}
        and original_origins == []
        and len(edge_delta) == 2 and len(origin_delta) == 1
    ):
        raise ValueError("original cached read or isolated origin scope changed")
    accepted, rejected = edge_delta
    source, = origin_delta
    if not (
        response["status"] == 200 and response["der"] == peer["der"] and response["sha256"] == digest
        and repeat["status"] == 409 and repeat["der"] == peer["der"] and repeat["bytes"] == 0
        and accepted == {"name": peer["dns"], "status": 200, "sha256": digest,
                         "origin": accepted["origin"], "revalidation": path}
        and accepted["origin"] is not None and accepted["origin"]["der"] == upstream["der"]
        and accepted["origin"]["status"] == 200 and accepted["origin"]["sha256"] == digest
        and rejected == {"name": peer["dns"], "status": 409, "sha256": repeat["sha256"],
                         "origin": None, "revalidation": path}
        and source == {"name": upstream["dns"], "status": 200, "sha256": digest,
                       "origin": None, "revalidation": path}
    ):
        raise ValueError("revalidation identity, digest, or one-origin control failed")
    return {
        "stage": 2,
        "original": {"cache": normal, "sourceRequests": original_origins, "sampled": False,
                     "freshOriginForOriginal": "unknown"},
        "forced": {"token": token, "path": path, "ingress": peer, "source": upstream,
                   "firstResponse": response, "replay": repeat, "edgeJournalDelta": edge_delta,
                   "sourceJournalDelta": origin_delta},
        "scope": "same-run local business entry and named origin, separate from ordinary sampling",
    }
