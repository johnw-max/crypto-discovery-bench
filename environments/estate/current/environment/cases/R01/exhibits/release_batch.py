def prepare(rows, approvals, batch_id):
    shares = {shop: n for shop, n in rows.items() if n > 0}
    if len(set(approvals)) < 2 or not shares:
        return None
    return dict(batch=batch_id, shares=shares, total=sum(shares.values()))
