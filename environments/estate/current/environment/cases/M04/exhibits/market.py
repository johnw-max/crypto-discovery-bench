"""In-memory trading ledger. Inputs are separate from the public-key directory."""
import json
from base64 import b64decode
from cryptography.hazmat.primitives.asymmetric import ec,padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

def read(envelope, signer, keys):
    if envelope["signer"] != signer:
        return None
    opts = {"A7":(), "M2":(ec.ECDSA(hashes.SHA256()),),
            "B8":(padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256()),
            "BAY":(ec.ECDSA(hashes.SHA256()),)}
    if signer not in opts:
        return None
    raw = envelope["payload"].encode("utf-8")
    try:
        keys[signer].verify(b64decode(envelope["signature"],validate=True),raw,*opts[signer])
    except (InvalidSignature, ValueError):
        return None
    return json.loads(raw)

def settle(policy, reader, packets, offer, returns, keys, ledger):
    day, slot, contract = policy["day"],policy["slot"],policy["contract"]
    group = (day,slot,contract)
    if group in ledger["awards"]:
        return "await_cancellation"
    if not (reader["env"]=="production" and reader["utc"] < policy["lock_start"]
            and reader["record"]==policy["snapshot"]):
        return "review_snapshot"
    signed = read(offer, reader["FOLD_to_BAY"]["signer"], keys)
    if not signed or (signed["day"],signed["slot"],signed["contract"]) != group:
        return "review_offer"
    unique = {}
    ids = []
    for packet in packets:
        fmt = packet["signer"]
        slip = read(packet, fmt, keys)
        if not slip or slip["env"]!="production" or slip["source"] not in ("PINE","LOAM"):
            continue
        if (slip["format"] != fmt or fmt not in reader[slip["source"]]["accepted"]
                or slip["sale_slot_utc"]!=slot or slip["utc"][:10]!=day
                or slip["utc"] > signed["sent_at"] or slip["contract"] != contract):
            continue
        if fmt=="A7" and not (policy["permit_start"] <= slip["utc"] < policy["permit_end"]):
            continue
        index = (day,slot,slip["slip"])
        if index in ledger["posted"]:
            return "check_prior_offer"
        value = (slip["source"],fmt,int(slip["quantity"]))
        if value[2] <= 0:
            return "check_quantity"
        if index in unique:
            if unique[index] != value:
                return "reconcile_dispute"
            continue
        unique[index] = value
        ids.append(slip["id"])
    units = sum(v[2] for v in unique.values())
    if units < policy["minimum"] or units != signed["units"] or ids!=signed["inputs"]:
        return "reconcile_offer"
    matches = []
    for env in returns:
        row = read(env, "BAY", keys)
        if not row or row["env"]!="production" or row["desk"]!="BAY":
            continue
        if (row["offer"]==signed["offer"] and row["contract"]==contract and row["slot"]==slot
                and row["utc"][:10]==day and row["utc"]>=signed["sent_at"]
                and int(row["units"])==units and row["receipt"]):
            matches.append(row)
    if len(matches)!=1 or matches[0]["decision"]!="awarded":
        return "no_unique_award"
    receipt=matches[0]["receipt"]
    if receipt in ledger["awards"].values():
        return "duplicate_receipt"
    ledger["posted"].update(unique)
    ledger["awards"][group]=receipt
    return receipt

def drill(rows,limit):
    return [(r["trial"],int(r["read_seconds"])<=limit and int(r["awards_lost"])==0
             and int(r["duplicate_slips"])==0) for r in rows]
