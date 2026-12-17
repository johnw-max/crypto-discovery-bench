def intake(stream, stops, policy, verify):
    readings = {}
    receipts = {}
    conflicts = set()
    for envelope in stream:
        item = verify(envelope)
        if not item:
            continue
        signer, row = item
        site = row['site']
        if row['scope'] != 'delivery' or site not in policy['sites']:
            continue
        group = (site,row['box'],row['seal'])
        allowed = policy['sites'][site]
        if signer == allowed['logger'] and row['type']=='sample':
            series = readings.setdefault(group,{})
            number = row['seq']
            if number in series and series[number] != row['celsius']:
                conflicts.add(group)
            series[number] = row['celsius']
        elif signer == allowed['receiver'] and row['type']=='receipt' and row['intact']:
            receipts.setdefault(group,set()).add(row['reference'])
    ledger = []
    for stop in stops:
        g = (stop['site'],stop['box'],stop['seal'])
        values = readings.get(g,{})
        if g in conflicts or set(values)!=set(range(stop['first'],stop['last']+1)):
            state='investigate_series'
        elif any(not policy['low']<=t<=policy['high'] for t in values.values()):
            state='review_exception'
        elif len(receipts.get(g,set()))!=1:
            state='await_receiver'
        else:
            state='submit_to_clerk'
        ledger.append((g,state))
    return ledger
