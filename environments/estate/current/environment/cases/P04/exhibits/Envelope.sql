-- Static reconciliation of accepted submissions, not eligibility or an award.
-- Receipt IDs, window IDs and content IDs are only meaningful inside one realm.
SELECT DISTINCT r.realm, r.window_id, r.lot, r.seq, r.id, r.content_id, r.received_at
FROM receipts r
JOIN windows w ON w.realm=r.realm AND w.window_id=r.window_id AND w.lot=r.lot
JOIN custody c ON c.receipt_id=r.id AND c.realm=r.realm AND c.content_id=r.content_id
WHERE w.realm='desk' AND w.lot='T8' AND w.window_id='W12'
  AND w.approved AND w.approved_at<=r.received_at AND w.revision=r.revision
  AND r.stamp_valid AND r.received_at < w.close_exclusive AND c.status='sealed'
ORDER BY r.seq;
