"""Synthetic clearing gate. A transport response never settles the batch."""
from hashlib import sha256

def assess(batch, channels, delivered):
    accepted = {(d['profile'], d['reference']) for d in delivered
                if d['verified'] and d['batch'] == batch and d['mode'] == 'exercise'}
    pending = sorted(set(channels) - accepted)
    return {'batch': batch, 'missing': pending, 'release': not pending,
            'digest': sha256(str(sorted(accepted)).encode()).hexdigest()}
