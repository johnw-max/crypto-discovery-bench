def reconcile(packets, policy, verify):
    """Build account exceptions without issuing tickets or cancelling journeys."""
    issues, uses, claims = {}, {}, {}
    for message in packets:
        checked = verify(message)
        if not checked:
            continue
        signer, e = checked
        if e['environment'] != 'live' or e['day'] != policy['service_day']:
            continue
        tag = (e['route'], e['trip'],e['ticket'],e['edition'])
        if signer==policy['issuer'] and e['kind']=='issue':
            issues[tag] = e
        if signer==policy['station_keys'].get(e.get('station')) and e['kind']=='use':
            uses.setdefault(tag,set()).add(e['journey_id'])
        if signer==policy['refund_key'] and e['kind']=='claim':
            claims[tag] = e['case']
    rows = []
    for tag, case in claims.items():
        if tag not in issues or tag[-1]!=policy['last_issued'].get('/'.join(tag[:3])):
            state='check_edition'
        elif uses.get(tag):
            state='usage_dispute'
        elif not all(policy['through'].get(site,'')>=issues[tag]['departure'] for site in policy['stations'][tag[0]]):
            state='await_station_close'
        else:
            state='clerk_review'
        rows.append((case,state))
    return rows
