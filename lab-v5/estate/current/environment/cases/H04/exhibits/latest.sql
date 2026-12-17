WITH ranked AS (
 SELECT region,ref,revision,event,seq,
 ROW_NUMBER() OVER (PARTITION BY region,ref,revision ORDER BY seq DESC) AS rn
 FROM outgoing_events WHERE verified = 1 AND kind = 'receipt'
)
SELECT region,ref,revision,event FROM ranked WHERE rn = 1;
