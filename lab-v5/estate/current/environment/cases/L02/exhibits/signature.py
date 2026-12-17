from base64 import b64decode
import json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,padding

def verified(envelope, profiles, keys):
    kid=envelope['kid']
    params={'EC':(ec.ECDSA(hashes.SHA256()),),'RSA':(padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256()),'ML':()}
    raw=envelope['wire'].encode('utf8')
    try:
        keys[kid].verify(b64decode(envelope['signature'],validate=True),raw,*params[profiles[kid]])
    except (InvalidSignature,KeyError,ValueError):
        return None
    return kid,json.loads(raw)
