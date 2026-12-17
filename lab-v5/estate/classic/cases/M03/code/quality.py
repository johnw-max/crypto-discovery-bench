"""Offline QA desk. Public keys are independently supplied from the exercise trust manifest."""
from base64 import b64decode
import json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

def authenticated(envelope, label, public):
    if envelope['signer'] != label:
        return None
    message = envelope['payload'].encode()
    opts = () if label in ('K-A2','K-B2') else (ec.ECDSA(hashes.SHA256()),)
    try:
        public[label].verify(b64decode(envelope['signature'],validate=True), message, *opts)
    except (InvalidSignature,ValueError):
        return None
    return json.loads(message)

def inspect(report, stamps, policy, public, at, client_receipts):
    zone = report['environment']
    line = report['line']
    label = policy['keys'].get(zone+'/'+line)
    if not label or report['key'] != label:
        return 'retain_for_review'
    evidence = authenticated(report['signed'], label, public)
    if evidence != {k:report[k] for k in ('environment','line','batch','digest','utc')}:
        return 'recheck_original'
    if zone == 'lab':
        return 'internal_log_only'
    stamp_matches = []
    for item in stamps:
        stamp = authenticated(item, policy['time_service'], public)
        if not stamp or not (report['utc'] <= stamp['utc'] <= at):
            continue
        if ((stamp['environment'],stamp['ref'],stamp['digest']) ==
            (zone,report['batch'],report['digest']) and stamp['receipt']
            and stamp['receipt'] == report['witness'] and stamp['state']=='posted'):
            stamp_matches.append(stamp)
    if len(stamp_matches) != 1:
        return 'hold_original'
    if line == 'B':
        if (zone,report['batch'],report['digest']) not in client_receipts:
            return 'await_client'
        return 'legacy_quality_review'
    permit = policy['permit']
    if (permit['batch']==report['batch'] and permit['key']==label
        and permit['start'] <= report['utc'] <= at < permit['end'] and permit['signed']):
        return 'send_to_quality_desk'
    return 'await_window'

def cold_check(records, limit):
    return [(x['ticket'],int(x['open_seconds'])<=limit and x['original_check']=='match'
             and x['time_proof']=='valid') for x in records]
