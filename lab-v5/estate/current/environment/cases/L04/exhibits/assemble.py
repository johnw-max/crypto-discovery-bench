def assemble(documents, policy, verify):
    events, acknowledgments, seen, exceptions = {}, {}, set(), set()
    for doc in documents:
        check = verify(doc)
        if not check:
            continue
        signer, event = check
        if event['book'] != policy['book'] or event['service_day'] != policy['day']:
            continue
        group = (event['lot'],event['revision'])
        if event['kind']=='return':
            if signer==policy['receiving_key']:
                acknowledgments.setdefault(group,[]).append(event)
            continue
        if event['kind']!='piece' or signer != policy['outposts'].get(event['post']):
            continue
        identity = (event['post'],event['id'])
        if identity in seen:
            continue
        seen.add(identity)
        pieces = events.setdefault(group,{})
        code = event['piece']
        if code in pieces or event['quantity']<=0:
            exceptions.add(group)
        pieces[code]=event['quantity']
    batches = []
    for declaration in policy['lots']:
        scope = (declaration['lot'],declaration['revision'])
        parts = events.get(scope,{})
        replies = acknowledgments.get(scope,[])
        if scope in exceptions or parts != declaration['pieces']:
            state='count_again'
        elif len(replies)!=1:
            state='await_unique_reply'
        else:
            reply = replies[0]
            state = ('present_for_review' if reply['total']==sum(parts.values())
                     and sorted(reply['members']) == sorted(parts)
                     and reply['state']=='registered' else 'check_receiving_log')
        batches.append((scope,state))
    return batches
