"""Read-only specimen inspection. No live requests, credentials, tokens or session creation."""
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa

def refresh(cache, site, publication, receipt, feed):
    if receipt["action"] != "refresh cache" or receipt["outcome"] != "loaded":
        return dict(cache)
    if site != receipt["site"] or publication["key"] != receipt["key"]:
        raise ValueError("refresh scope")
    if publication["environment"] != receipt["env"] or publication["state"] != "visible":
        raise ValueError("unavailable publication")
    key = (publication["issuer"],publication["key"])
    return {**cache, key:feed[key]}

def inspect(data, signature, cache, binding, env):
    item = json.loads(data)
    if (item["source"],item["audience"],item["environment"],item["kid"]) != (
            binding["issuer"],binding["consumer"],env,binding["key"]):
        raise ValueError("outside audience or pinned route")
    key = cache[(item["source"],item["kid"])]
    if isinstance(key,rsa.RSAPublicKey):
        key.verify(signature,data,padding.PKCS1v15(),hashes.SHA256())
    else:
        key.verify(signature,data,ec.ECDSA(hashes.SHA256()))
    return item

def reconcile(data, signature, cache, binding, env, callbacks):
    item = inspect(data,signature,cache,binding,env)
    rows = [r for r in callbacks if (r["assertion"],r["consumer"],r["key"],r["env"])
            == (item["record"],item["audience"],item["kid"],item["environment"])]
    if len(rows)>1:
        raise ValueError("conflicting receipts")
    return {"record":item["record"], "receipt":rows[0]["event"] if rows else None}

def desktop(initial, publication, receipt, feed, statement, signature, route, callbacks):
    cache = refresh(initial,"desk-a",publication,receipt,feed)
    return reconcile(statement,signature,cache,route,"production",callbacks)

def inspect_archive(data, signature, historical_keys, binding, callbacks):
    if binding["purpose"] != "verify issued record":
        raise ValueError("historical records only")
    return reconcile(data,signature,historical_keys,binding,"production",callbacks)
